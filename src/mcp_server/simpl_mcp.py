#!/usr/bin/env python3

from __future__ import annotations

import contextvars
from contextlib import contextmanager
import errno
import hashlib
import json
import os
import re
import secrets
import stat as stat_module
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Annotated, Any, Callable, Literal, Mapping, NoReturn

if TYPE_CHECKING:
    from simplwin_project import ProjectLock

_HERE = Path(__file__).resolve().parent
_SOURCE = _HERE.parent
_ROOT = _SOURCE.parent if _SOURCE.name == "src" else _SOURCE
for _sub in ("lib/ctpdbg", "../ctpdbg"):
    _p = _HERE / _sub
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
if str(_SOURCE) not in sys.path:
    sys.path.insert(0, str(_SOURCE))

import ctpdbg  # noqa: E402  (ctpdbg/ctpdbg.py)
from smw_parser import device_connectivity as device_connectivity_lib  # noqa: E402
from smw_parser import sig_parser  # noqa: E402
from simplwin_controller.adapters import max_preview_assembly_count  # noqa: E402
from simplwin_controller.controller import (  # noqa: E402
    ControllerConfig,
    SimplWinController,
)
from simplwin_controller.site_profile import load_site_profile  # noqa: E402
from simplwin_controller.errors import RegistryError  # noqa: E402
from simplwin_controller.release import source_identity  # noqa: E402

from fastmcp import FastMCP  # noqa: E402
from fastmcp.exceptions import ToolError  # noqa: E402
from fastmcp.resources import ResourceContent, ResourceResult  # noqa: E402
from fastmcp.server.middleware import Middleware  # noqa: E402
from fastmcp.tools import ToolResult  # noqa: E402
from fastmcp.utilities.types import Image  # noqa: E402
from pydantic import Field, SkipValidation, StrictBool, StrictInt, StrictStr  # noqa: E402

from mcp_server import access  # noqa: E402
from mcp_server.access import identity  # noqa: E402
from simplwin_controller import discovery as bounded_discovery  # noqa: E402

_SITE = load_site_profile()
_ROUTE_ARGUMENT = "node" if _SITE.remote_route.label == "node" else f"{_SITE.remote_route.label}_node"


def _site_description(function):
    function.__doc__ = function.__doc__.format(text=_SITE.mcp_text, route_argument=_ROUTE_ARGUMENT)
    return function


PROGRAMS_ROOT = Path(os.environ.get("SIMPL_PROGRAMS_ROOT", "/programs")).resolve()
CRESTRON_USER = os.environ.get("CRESTRON_USER", "")
CRESTRON_PASS = os.environ.get("CRESTRON_PASS")
CRESTRON_KNOWN_HOSTS = (
    Path(
        os.environ.get(
            "SIMPL_KNOWN_HOSTS", "/run/simplwin-secrets/crestron_known_hosts"
        )
    )
    .expanduser()
    .absolute()
)
DEFAULT_SLOT = int(os.environ.get("SIMPL_DEFAULT_SLOT", "1"))
ASSET_STORE_ROOT = Path(os.environ.get("SIMPLWIN_ASSET_STORE", "/assets")).resolve()
OUTPUT_ROOT = Path(os.environ.get("SIMPLWIN_OUTPUT_ROOT", "/outputs")).resolve()
HOME_DOTNET = os.environ.get("SIMPLWIN_HOME_DOTNET", "").strip()
# Pin an explicit toolchain folder or follow the promoted generation at the start of each call.
VENDOR_TOOLCHAIN_ROOT = Path(
    os.environ.get("SIMPL_VENDOR_TOOLCHAIN_ROOT", "/vendor-toolchain")
).resolve()
VENDOR_TOOLCHAIN_FIXED = "SIMPL_VENDOR_TOOLCHAIN_ROOT" in os.environ


def _scratch_root() -> str:
    return str(Path(tempfile.gettempdir()).resolve(strict=True))


BENCH_ALLOWLIST = [
    h.strip()
    for h in os.environ.get("SIMPL_BENCH_ALLOWLIST", "").split(",")
    if h.strip()
]
TARGET_POLICIES = tuple(
    p.strip()
    for p in os.environ.get("SIMPL_TARGET_POLICIES", "").split(",")
    if p.strip()
)

controller = SimplWinController(
    ControllerConfig(
        repo_root=os.environ.get("SIMPLWIN_REPO_ROOT") or _ROOT,
        live_host_allowlist=tuple(BENCH_ALLOWLIST),
        profile="product-native",
    ),
)
SOURCE_IDENTITY = source_identity()
from mcp_server import readiness  # noqa: E402

mcp = FastMCP(
    "simplwin",
    version=SOURCE_IDENTITY["source_sha"] or "unknown",
    lifespan=readiness.lifespan(controller),
)

from mcp_server.diagnostics import BUILD_REVIEW_FIELDS, DiagnosticsMiddleware, Refusal as _refusal  # noqa: E402

mcp.add_middleware(DiagnosticsMiddleware(
    source_sha=SOURCE_IDENTITY["source_sha"],
    path=os.environ.get("SIMPLWIN_MCP_DIAGNOSTICS"),
))

FIELD_ONLY_TOOLS = frozenset({
    "server_release_identity", "server_connection_info", "controller_capabilities", "controller_route",
    "field_open", "field_probe", "field_close", "discover_programs", "describe_program", "read_program",
    "read_symbol", "search_signals", "resolve_signal", "get_signal_map", "trace_signal", "read_output_artifact",
    "explain_call", "home_log_read", "field_home_log", "home_map_read", "home_map_diff",
})

#: Withdrawn tools must also disappear from connection guidance.
_WITHDRAWN_TOOLS: set[str] = set()


def _withdraw_tool(name: str) -> None:
    mcp.remove_tool(name)
    _WITHDRAWN_TOOLS.add(name)


def _registered_tools() -> set[str]:
    return set(access.TOOL_CLASSES) - _WITHDRAWN_TOOLS


def _offered_tools() -> list[str]:
    context = access.current()
    registered = sorted(_registered_tools())
    return access.visible_tools(context.principal, registered) if context else registered


def _connection_routes() -> dict[str, dict[str, Any]]:
    from mcp_server import guidance
    from simplwin_controller.field import configuration

    folder = _toolchain()
    routes = guidance.connection_routes(
        registered=_registered_tools(), offered=set(_offered_tools()),
        field={**configuration().report(), "processor_login_configured": bool(CRESTRON_USER and CRESTRON_PASS)},
        programs_mounted=PROGRAMS_ROOT.is_dir(),
        crestron_database_installed=folder.agrees is True or folder.imported_tables,
        live_targets=len(BENCH_ALLOWLIST),
    )
    if routes["deploy"]["available"] and access.current() is None:
        routes["deploy"]["targets"] = _local_live_targets()
    return routes


def _local_live_targets() -> list[dict[str, str]]:
    """The full server allowlist is visible only to the local operator."""

    policies: dict[str, str] = {}
    try:
        configured = _configured_policies()
        for entry, policy in zip(TARGET_POLICIES, configured.values()):
            policies[policy.host] = entry
    except (OSError, ValueError):
        policies = {}
    return [
        {"host": host, **({"target_policy": policies[host]} if host in policies else {})}
        for host in BENCH_ALLOWLIST[:32]
    ]


def _install_instructions() -> None:
    from mcp_server import guidance

    try:
        mcp.instructions = guidance.instructions(
            _connection_routes(), source_sha=SOURCE_IDENTITY["source_sha"]
        )
    except Exception as failure:
        print(f"simplwin-mcp instructions fallback: {type(failure).__name__}", file=sys.stderr)
        mcp.instructions = guidance.FALLBACK_INSTRUCTIONS


def _call_id() -> str:
    from mcp_server.access.context import request_metadata

    return request_metadata().get("call_id") or secrets.token_hex(16)


@contextmanager
def _input_field(code: str | None, field: str, reason: str):
    try:
        yield
    except (access.AccessDenied, ToolError):
        raise
    except (OSError, ValueError, TypeError, RuntimeError) as cause:
        if code is None:
            raise
        raise _refusal(code, cause, input_errors={field: reason}) from None


@contextmanager
def _review_execution():
    try:
        yield
    except (access.AccessDenied, ToolError):
        raise
    except Exception as cause:
        raise _refusal("run-ended-without-report", cause, stage="execution") from None


def _terminal_result(
    tool: str, report: dict[str, Any], *, limit: int, retain: str = "always",
    next_action: str = "", keep: tuple[str, ...] = (),
) -> dict[str, Any]:
    from mcp_server import diagnostics, receipts

    call_id = _call_id()
    fits = bounded_discovery.canonical_size(report) <= limit
    if not next_action:
        next_action = (
            "Use the reported output." if report.get("success") is True
            else "Read reason_code and stage, change the implicated input, then call again. "
                 "explain_call returns the complete report."
        )
    terminal = receipts.terminal_outcome(report, call_id=call_id, next_action=next_action)
    link = None
    if retain == "always" or (retain == "overflow" and not fits):
        try:
            link = receipts.persist(_output_root(), call_id=call_id, tool=tool, report=report, terminal=terminal)
        except access.AccessDenied:
            raise
        except (OSError, ValueError):
            terminal["next"] += " The complete report could not be retained on this server."
    if link is None:
        terminal["call_id"] = None
    diagnostics.note(
        receipt=call_id if link else None,
        **({} if report.get("success") is True else {
            "reason_code": terminal["reason_code"], "stage": terminal["stage"],
        }),
    )
    return receipts.bounded(report, terminal=terminal, link=link, limit=limit, fits=fits, keep=keep)


_EDIT_LIMIT = 4_096


def _build_next(report: Mapping[str, Any]) -> str:
    parts = (report, report.get("execution_result"), report.get("device_tree_result"))
    published = next((part["publication"].get("output_filename") for part in parts
                      if isinstance(part, Mapping) and isinstance(part.get("publication"), Mapping)), None)
    if not isinstance(published, str):
        return "Use the published output named in publication."
    return (
        f"To build it: adopt_program_project(program, output_name, entrypoint_source={published!r}) with the "
        "program and library_entries this project was adopted with, then compile_native_project with the manifest "
        "and lock that adopt returns."
    )


def _edit_result(tool: str, report: dict[str, Any]) -> dict[str, Any]:
    """An answer that fits is returned whole; a larger one is summarized behind a receipt."""
    from mcp_server import receipts

    if bounded_discovery.canonical_size(report) <= _EDIT_LIMIT:
        return report
    call_id = _call_id()
    bundle = report.get("bundle")
    if not isinstance(bundle, Mapping) and isinstance(report.get("execution_result"), Mapping):
        bundle = report["execution_result"].get("bundle")
    if report.get("success") is not True:
        next_action = "Read the report's reason, change the implicated input, then call again."
    elif isinstance(bundle, Mapping) and isinstance(bundle.get("root_name"), str):
        root = bundle["root_name"]
        next_action = (
            f"Built files are in {root}/{bundle.get('artifacts_directory') or 'artifacts'}/ and the edited "
            f"source is {root}/{bundle.get('source_path')}; read them with read_output_artifact."
        )
    else:
        next_action = _build_next(report)
    terminal = receipts.terminal_outcome(report, call_id=call_id, next_action=next_action)
    status = receipts.build_status(report)
    if status is not None:
        terminal["compiler"] = {"ran": status in {"passed", "failed"}, "status": status}
    link = None
    try:
        link = receipts.persist(_output_root(), call_id=call_id, tool=tool, report=report, terminal=terminal)
    except access.AccessDenied:
        raise
    except (OSError, ValueError):
        terminal["next"] += " The complete report could not be retained on this server."
    if link is None:
        terminal["call_id"] = None
    else:
        terminal["next"] += " explain_call(call_id) reads the complete report."
    return receipts.edit_summary(
        report, terminal=terminal, link=link, limit=_EDIT_LIMIT, size=bounded_discovery.canonical_size,
    )


class _ResumeContextInputGuard(Middleware):
    """Refuse extra arguments before framework validation can echo their values."""

    async def on_call_tool(self, context, call_next):
        if context.message.name == "program_resume_context":
            arguments = context.message.arguments
            if (
                not isinstance(arguments, dict)
                or "program" not in arguments
                or not set(arguments) <= {"program", "receipt"}
            ):
                raise ToolError("resume-reference-invalid")
        return await call_next(context)


mcp.add_middleware(_ResumeContextInputGuard())


class _ModuleImpactInputGuard(Middleware):
    """Keep rejected impact arguments out of framework validation messages."""

    async def on_call_tool(self, context, call_next):
        if context.message.name == "module_upgrade_impact_page":
            arguments = context.message.arguments
            required = {
                "before_project_manifest",
                "before_project_lock",
                "after_project_manifest",
                "after_project_lock",
                "upgrade_request",
                "symbol_handle",
            }
            if (
                not isinstance(arguments, dict)
                or not required <= set(arguments)
                or not set(arguments) <= required | {"section", "limit", "cursor"}
            ):
                raise ToolError("module-upgrade-impact-invalid")
        return await call_next(context)


mcp.add_middleware(_ModuleImpactInputGuard())


class _ModulePreflightInputGuard(Middleware):
    """Reject malformed preflight arguments without echoing caller data."""

    async def on_call_tool(self, context, call_next):
        if context.message.name == "program_input_references":
            arguments = context.message.arguments
            if (
                not isinstance(arguments, dict) or "program" not in arguments
                or not set(arguments) <= {"program", "project_manifest", "project_lock", "entrypoint", "section", "limit", "cursor"}
            ):
                raise ToolError("input-reference-invalid")
        if context.message.name == "preflight_program_modules":
            arguments = context.message.arguments
            required = {"project_manifest", "project_lock"}
            if (
                not isinstance(arguments, dict)
                or not required <= set(arguments)
                or not set(arguments) <= required | {"entrypoint", "section", "limit", "cursor"}
            ):
                raise ToolError("module-preflight-invalid")
        return await call_next(context)


mcp.add_middleware(_ModulePreflightInputGuard())


class _BuildReviewInputGuard(Middleware):
    async def on_call_tool(self, context, call_next):
        shape = BUILD_REVIEW_FIELDS.get(context.message.name)
        if shape is not None:
            required, optional = shape
            arguments = context.message.arguments or {}
            if not isinstance(arguments, dict):
                raise _refusal("build-review-fields-invalid", input_errors={"arguments": "expected an object"})
            errors = {key: "required" for key in sorted(required.difference(arguments))}
            if not arguments.keys() <= required | optional:
                errors["arguments"] = "contains an unsupported field"
            if errors:
                raise _refusal("build-review-fields-invalid", input_errors=errors)
        return await call_next(context)


mcp.add_middleware(_BuildReviewInputGuard())


class _ProcessorSwapInputGuard(Middleware):
    """Keep new planning argument refusals free of framework input echoes."""

    async def on_call_tool(self, context, call_next):
        name = context.message.name
        if name in {"processor_swap_request_schema", "plan_processor_swap"}:
            arguments = context.message.arguments or {}
            expected = set() if name == "processor_swap_request_schema" else {"program", "packet"}
            if not isinstance(arguments, dict) or set(arguments) != expected:
                raise ToolError("SWAP-PACKET-INVALID")
        return await call_next(context)


mcp.add_middleware(_ProcessorSwapInputGuard())


@dataclass(frozen=True)
class ToolchainFolder:
    root: Path
    source: str
    generation: str | None
    agrees: bool | None
    reason: str | None
    imported_tables: bool = False

    def report(self) -> dict[str, Any]:
        return {"source": self.source, "generation": self.generation, "agrees": self.agrees, "reason": self.reason}


_TOOLCHAIN_PIN: contextvars.ContextVar[ToolchainFolder | None] = contextvars.ContextVar(
    "simplwin_toolchain_pin", default=None
)


def _select_toolchain() -> ToolchainFolder:
    from simplwin_project import generation_folder

    promoted = generation_folder.promoted_folder(ASSET_STORE_ROOT)
    if promoted.root is not None and not VENDOR_TOOLCHAIN_FIXED:
        return ToolchainFolder(promoted.root, "promoted", promoted.generation, True, None)
    source = "fixed" if VENDOR_TOOLCHAIN_FIXED else "default-mount"
    stated = generation_folder.folder_generation(VENDOR_TOOLCHAIN_ROOT)
    if promoted.generation is None:
        imported = generation_folder.imported_folder(ASSET_STORE_ROOT)
        if imported is not None:
            if VENDOR_TOOLCHAIN_ROOT.resolve() == imported:
                return ToolchainFolder(VENDOR_TOOLCHAIN_ROOT, source, stated, True, None)
            if not VENDOR_TOOLCHAIN_FIXED:
                return ToolchainFolder(VENDOR_TOOLCHAIN_ROOT, source, stated, None, "separate-import-folder", imported_tables=True)
        agrees, reason = None, promoted.reason
    elif stated == promoted.generation:
        agrees, reason = True, None
    else:
        agrees = None if stated is None else False
        reason = (("folder-generation-unknown" if stated is None else "fixed-folder-differs")
                  if VENDOR_TOOLCHAIN_FIXED else promoted.reason)
    return ToolchainFolder(VENDOR_TOOLCHAIN_ROOT, source, stated, agrees, reason)


def _toolchain() -> ToolchainFolder:
    return _TOOLCHAIN_PIN.get() or _select_toolchain()


class _ToolchainPin(Middleware):
    """Pin the generation folder at the start of each call, so a promotion cannot mix two generations in one call."""

    async def on_call_tool(self, context, call_next):
        folder = _select_toolchain()
        token = _TOOLCHAIN_PIN.set(folder)
        try:
            from mcp_server import diagnostics

            diagnostics.note(toolchain=folder.generation or folder.source)
            return await call_next(context)
        finally:
            _TOOLCHAIN_PIN.reset(token)


mcp.add_middleware(_ToolchainPin())


def _safe_path(rel_or_abs: str, *, suffixes: tuple[str, ...] | None = None) -> Path:
    cand = Path(rel_or_abs)
    p = (cand if cand.is_absolute() else (PROGRAMS_ROOT / cand)).resolve()
    if PROGRAMS_ROOT not in p.parents and p != PROGRAMS_ROOT:
        raise ValueError(
            f"path escapes programs root: {rel_or_abs!r}; paths outside the programs "
            f"root are refused by design -- the server operator places a job under the "
            f"programs root; name it by its discover_programs handle"
        )
    if not p.exists():
        raise FileNotFoundError(
            f"no such file under programs root: {rel_or_abs!r}; configured root: {PROGRAMS_ROOT}. "
            "Use discover_programs to find this server's program handle. If the job is missing, "
            "ask the server operator to place it under the programs root; then adopt_program_project "
            "for locked authoring."
        )
    if suffixes and p.suffix.lower() not in suffixes:
        raise ValueError(f"expected one of {suffixes}, got {p.suffix!r}")
    return access.require_corpus_path(p, PROGRAMS_ROOT)


def _path_free_oserror(exc: OSError) -> OSError:
    try:
        return type(exc)(exc.errno, exc.strerror)
    except Exception:
        return OSError(exc.errno, exc.strerror)


def _safe_exists(path: Path, *, path_free_on_failure: bool) -> bool:
    try:
        return path.exists()
    except OSError as exc:
        if path_free_on_failure:
            raise _path_free_oserror(exc) from None
        raise


def _sibling_sig(smw: Path, *, path_free_on_failure: bool = False) -> Path | None:
    sig = smw.with_suffix(".sig")
    return sig if _safe_exists(sig, path_free_on_failure=path_free_on_failure) else None


def _extract_owner_paths(*values: Any) -> list[str]:
    root = str(PROGRAMS_ROOT)
    found: list[str] = []

    def _walk(value: Any) -> None:
        if isinstance(value, Path):
            value = str(value)
        if isinstance(value, str):
            if value.startswith(root):
                found.append(value)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _walk(item)
        elif isinstance(value, dict):
            for item in value.values():
                _walk(item)

    for v in values:
        _walk(v)
    return found


def _redact_owner_paths(text: str, *paths: str) -> str:
    result = text
    seen: set[str] = set()
    for raw in (*paths, str(PROGRAMS_ROOT)):
        if not raw or raw in seen:
            continue
        seen.add(raw)
        result = result.replace(raw, "<program>")
        result = result.replace(repr(raw), "<program>")
        if "\\" in raw:
            # Windows path reprs can escape separators or use forward slashes.
            result = result.replace(repr(raw)[1:-1], "<program>")
            result = result.replace(raw.replace("\\", "/"), "<program>")
    return result


def _resolve_reference(
    text: str, *, suffixes: tuple[str, ...] | None = None
) -> tuple[Path, str, bool]:
    """Return the confined path and the caller-visible reference to use in its place."""
    text = text.strip()
    if identity.is_program_handle(text):
        p = _resolve_program_handle(text)
        if suffixes and p.suffix.lower() not in suffixes:
            raise ValueError(f"expected one of {suffixes}, got {p.suffix!r}")
        return p, text, True
    p = _safe_path(text, suffixes=suffixes)
    return p, p.relative_to(PROGRAMS_ROOT).as_posix(), False


def _resolve_program(program: str) -> dict[str, Any]:
    p, reference, is_handle = _resolve_reference(str(program))
    if p.suffix.lower() == ".smw":
        return {
            "smw": p,
            "sig": _sibling_sig(p, path_free_on_failure=is_handle),
            "reference": reference,
            "is_handle": is_handle,
        }
    if p.suffix.lower() == ".sig":
        smw = p.with_suffix(".smw")
        exists = _safe_exists(smw, path_free_on_failure=is_handle)
        return {
            "smw": smw if exists else None,
            "sig": p,
            "reference": reference,
            "is_handle": is_handle,
        }
    raise ValueError(f"program must be a .smw or .sig path, got {p.suffix!r}")


def _diagnose(is_handle: bool, func, *args, **kwargs):
    """A library exception can expose an owner path even before the controller formats a result."""

    try:
        return func(*args, **kwargs)
    except access.AccessDenied:
        raise
    except Exception as exc:
        if not is_handle:
            raise
        redacted = _redact_owner_paths(
            str(exc), *_extract_owner_paths(*args, *kwargs.values())
        )
        try:
            reraised: Exception = type(exc)(redacted)
        except Exception:
            reraised = RuntimeError(redacted)
        raise reraised from None


def _require_pass() -> str:
    if not CRESTRON_PASS:
        raise RuntimeError(
            "CRESTRON_PASS is not configured on the server; bench tools are "
            "disabled. Configure an owner-only credential file and restart the server."
        )
    if not CRESTRON_USER:
        raise RuntimeError("CRESTRON_USER is not configured on the server")
    return CRESTRON_PASS


def _require_known_hosts() -> Path:
    if CRESTRON_KNOWN_HOSTS.is_symlink() or not CRESTRON_KNOWN_HOSTS.is_file():
        raise RuntimeError(
            "SIMPL_KNOWN_HOSTS is not a regular pinned host-key file; "
            "live deployment is disabled"
        )
    return CRESTRON_KNOWN_HOSTS


def _bind_document_targets(*documents: str) -> None:
    for document in documents:
        access.require_document_target(Path(document))


def _check_host(host: str) -> str:
    host = host.strip()
    if not BENCH_ALLOWLIST:
        raise ValueError(
            "SIMPL_BENCH_ALLOWLIST is empty; live targets are disabled. The server's --bench-allowlist "
            "(SIMPL_BENCH_ALLOWLIST) names a target."
        )
    if host not in BENCH_ALLOWLIST:
        raise ValueError(
            f"host {host!r} not in SIMPL_BENCH_ALLOWLIST ({BENCH_ALLOWLIST})"
        )
    if TARGET_POLICIES:
        _host_policy(host)
    return access.require_target_host(host)


def _no_live_target(command: str) -> NoReturn:
    """The empty-allowlist refusal of a tool that contacts nothing, naming the CLI command that needs no target."""
    raise ValueError(
        "SIMPL_BENCH_ALLOWLIST is empty: this server has no live target, and this tool is bound to one though it "
        "contacts nothing. The server's --bench-allowlist (SIMPL_BENCH_ALLOWLIST) names a target; "
        f"`{command}` does the same work on the same files with no target."
    )


#: These tools can reach raw signums or console commands outside the target policy's program.
POLICY_UNBINDABLE_TOOLS = (
    "send_console_command",
    "stim_digital",
    "stim_analog",
    "watch_signals",
    "bench_stim_sequence",
    "panel_stim",
)


def _configured_policies() -> dict[Path, Any]:
    from simpl_uploader.transaction import TargetPolicy

    policies: dict[Path, Any] = {}
    for entry in TARGET_POLICIES:
        path = _safe_path(entry, suffixes=(".json",))
        policies[path] = TargetPolicy.load(path)
    return policies


def _host_policy(host: str) -> tuple[Path, Any]:
    matches = [
        (path, policy)
        for path, policy in _configured_policies().items()
        if policy.host == host
    ]
    if len(matches) != 1:
        raise ValueError(
            f"host {host!r} is not named by exactly one of this server's "
            "target policies (SIMPL_TARGET_POLICIES)"
        )
    path, policy = matches[0]
    policy.require_route()
    return path, policy


def _target_policy(rel_or_abs: str) -> Path:
    path = _safe_path(rel_or_abs, suffixes=(".json",))
    if TARGET_POLICIES and path not in _configured_policies():
        raise ValueError(
            "target_policy is not one of this server's target policies "
            "(SIMPL_TARGET_POLICIES)"
        )
    return path


def _check_policy_slot(host: str, slot: Any) -> None:
    if not TARGET_POLICIES:
        return
    _path, policy = _host_policy(host)
    if isinstance(slot, bool) or slot not in policy.allowed_slots:
        raise ValueError(
            f"slot {slot!r} is not allowed by the target policy for {host!r}"
        )


def _refuse_policy_unbindable() -> None:
    if TARGET_POLICIES:
        raise ValueError(
            "this server binds every live call to a target policy; signum and "
            "raw-console tools bind no program identity or slot -- use "
            "scenario_probe, scenario_watch or scenario_run"
        )


def _record_path(record_name: str | None, kind: str) -> Path:
    name = record_name or (
        f"{kind}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(3)}"
    )
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,90}", name):
        raise ValueError("record_name must be a bounded filename-safe identifier")
    root = _output_root().absolute()
    path = root / f"{name}.json"
    if root.is_symlink() or not root.is_dir() or path.exists() or path.is_symlink():
        raise ValueError("record_name must name a new file under the output root")
    return access.note_output_path(path, f"{name}.json")


def _with_record(outcome: Any, record: Path, *, freshness_in_record: bool = False) -> dict[str, Any]:
    """Write the same record bytes as the matching deploy CLI, including its freshness field."""

    from simpl_uploader.transaction_cli import render_record, write_record

    result = outcome.to_dict()
    data = getattr(outcome, "data", None)
    if not isinstance(data, Mapping) or not data.get("schema_version"):
        return result
    value = dict(data)
    if freshness_in_record and outcome.source_freshness is not None:
        value["source_freshness"] = dict(outcome.source_freshness)
    try:
        write_record(record, value)
    except (OSError, ValueError) as exc:
        result["success"] = False
        result["evidence_errors"] = [f"record could not be written ({type(exc).__name__})"]
        return result
    payload = render_record(value).encode("utf-8")
    result["record"] = {
        "path": str(record),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "bytes": len(payload),
    }
    return result


def _plan_record(value: Mapping[str, Any], record: Path) -> dict[str, Any]:
    from simpl_uploader.transaction_cli import render_record, write_record

    write_record(record, value)
    payload = render_record(value).encode("utf-8")
    return {
        **value,
        "record": {"path": str(record), "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)},
    }


def _output_root() -> Path:
    return access.output_root(OUTPUT_ROOT)


def _new_output(name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", name):
        raise ValueError("output_name must be a bounded filename-safe identifier")
    root = _output_root()
    output = root / name
    if output.resolve() != output or output.exists() or output.is_symlink():
        raise ValueError(
            "output path must be a new directory under SIMPLWIN_OUTPUT_ROOT"
        )
    return access.note_output_path(output, name)


def _existing_output_dir(name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", name):
        raise ValueError("candidate_root must be a bounded filename-safe identifier")
    root = _output_root()
    candidate = root / name
    absolute = candidate.absolute()
    path = absolute.resolve()
    if root not in path.parents or path != absolute or not path.is_dir():
        raise ValueError(
            "candidate_root must be an existing directory directly under SIMPLWIN_OUTPUT_ROOT"
        )
    return path


def _require_suffixed_name(name: str, suffix: str) -> None:
    pattern = r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}" + re.escape(suffix)
    if not re.fullmatch(pattern, name, re.I):
        passing = f"; {name + suffix!r} would pass" if re.fullmatch(pattern, name + suffix, re.I) else ""
        raise ValueError(f"output_name must be a bounded filename ending in {suffix}{passing}")


def _new_output_index(name: str) -> Path:
    _require_suffixed_name(name, ".json")
    root = _output_root().absolute()
    output = root / name
    if root.is_symlink() or not root.is_dir() or output.exists() or output.is_symlink():
        raise ValueError(
            "corpus index output must be a new file under SIMPLWIN_OUTPUT_ROOT"
        )
    return access.note_output_path(output, name)


def _new_output_scenario(name: str) -> Path:
    _require_suffixed_name(name, ".json")
    root = _output_root().absolute()
    output = root / name
    if root.is_symlink() or not root.is_dir() or output.exists() or output.is_symlink():
        raise ValueError(
            "rebound scenario must be a new file under SIMPLWIN_OUTPUT_ROOT"
        )
    return access.note_output_path(output, name)


def _dual_root_input(rel_or_abs: str, *, suffix: str) -> Path:
    candidate = Path(rel_or_abs)
    if candidate.is_absolute():
        path = candidate.resolve()
        programs, outputs = PROGRAMS_ROOT, _output_root().absolute()
        for root in (programs, outputs):
            if root in path.parents or path == root:
                break
        else:
            raise ValueError(
                f"path escapes the programs and output roots: {rel_or_abs!r}"
            )
        if not path.is_file():
            raise FileNotFoundError(f"no such file: {rel_or_abs!r}")
        if path.suffix.lower() != suffix:
            raise ValueError(f"expected {suffix!r}, got {path.suffix!r}")
        # Absolute corpus paths bypass _safe_path and need the same scope check here.
        if root is programs:
            access.require_corpus_path(path, programs)
        return path
    try:
        return _safe_path(rel_or_abs, suffixes=(suffix,))
    except (FileNotFoundError, ValueError):
        return _safe_output_file(rel_or_abs, suffixes=(suffix,))


def _binding_input(rel_or_abs: str, *, suffix: str) -> Path:
    return _dual_root_input(rel_or_abs, suffix=suffix)


def _rebind_source(rel_or_abs: str) -> tuple[Path, bool]:
    text = str(rel_or_abs).strip()
    if identity.is_program_handle(text):
        return _resolve_program_handle(text), True
    return _dual_root_input(text, suffix=".smw"), False


def _rebind_scenario_input(rel_or_abs: str) -> Path:
    try:
        return _dual_root_input(rel_or_abs, suffix=".json")
    except (FileNotFoundError, _MissingOutput):
        raise _no_document_file("scenario", rel_or_abs, " or one this server wrote under its output root") from None


_DOCUMENT_WRITERS = {
    "scenario": ("simplwin.typed-scenario/v1",
                 "simplwin scenario draft --source SMW --package LPZ --output FILE --slot N --host HOST"),
    "transaction": ("simplwin.processor-transaction/v1",
                    "simplwin transaction draft --output FILE --package LPZ --build-result JSON --source SMW "
                    "--scenario JSON --target-policy JSON --known-hosts FILE --grant TEXT "
                    "(--empty | --running COMPILED_ON)"),
}


def _document_file(rel_or_abs: str, kind: str) -> Path:
    try:
        return _safe_path(rel_or_abs, suffixes=(".json",))
    except FileNotFoundError:
        raise _no_document_file(kind, rel_or_abs, "") from None


def _no_document_file(kind: str, rel_or_abs: str, elsewhere: str) -> FileNotFoundError:
    schema, command = _DOCUMENT_WRITERS[kind]
    shown = rel_or_abs if len(rel_or_abs) <= 64 else rel_or_abs[:61] + "..."
    return FileNotFoundError(
        f"{kind} {shown!r} is not a file: a {kind} is a {schema} .json file under this server's programs root "
        f"({PROGRAMS_ROOT}){elsewhere}, named by its path there, never an inline document. `{command}` writes one "
        "that validates as written."
    )


def _new_output_source(name: str) -> Path:
    _require_suffixed_name(name, ".smw")
    root = _output_root().absolute()
    output = root / name
    if root.is_symlink() or not root.is_dir() or output.exists() or output.is_symlink():
        raise ValueError(
            "authoring output must be a new file under SIMPLWIN_OUTPUT_ROOT"
        )
    return access.note_output_path(output, name)


def _clz_output(name: str, replace_sha256: str | None) -> Path:
    """Resolve one direct CLZ output; the adapter owns publication refusal."""

    _require_suffixed_name(name, ".clz")
    root = _output_root().absolute()
    output = root / name
    if root.is_symlink() or not root.is_dir():
        raise ValueError("CLZ output must stay directly under SIMPLWIN_OUTPUT_ROOT")
    return access.note_output_path(output, name)


class _MissingOutput(ValueError):
    def __init__(self, relative: PurePosixPath) -> None:
        super().__init__(f"no file {relative.as_posix()} in your output folder")
        self.relative = relative


def _safe_output_file(
    rel_or_abs: str, *, suffixes: tuple[str, ...], create_namespace: bool = True
) -> Path:
    candidate = Path(rel_or_abs)
    if create_namespace:
        root = _output_root()
    else:
        root = OUTPUT_ROOT
        context = access.current()
        if context is not None:
            root = root / context.output_namespace
        if root.is_symlink() or not root.is_dir():
            raise ValueError("output namespace is not an existing directory")
        root = root.resolve()
    if candidate.is_absolute():
        # Allow aliases above the configured root but reject symlinks within it.
        for ancestor in candidate.parents:
            if ancestor.resolve() == root:
                candidate = candidate.relative_to(ancestor)
                break
    absolute = (candidate if candidate.is_absolute() else root / candidate).absolute()
    path = absolute.resolve()
    if root in path.parents and path == absolute and not path.exists() and not path.is_symlink():
        raise _MissingOutput(PurePosixPath(path.relative_to(root).as_posix()))
    if root not in path.parents or path != absolute or not path.is_file():
        raise ValueError("build artifact must be a regular file under output root")
    if path.suffix.casefold() not in suffixes:
        raise ValueError(f"expected one of {suffixes}, got {path.suffix!r}")
    return path


#: A leading dot keeps the namespace's shared asset store outside the user-selectable output names.
ADOPTED_STORE_DIR = ".simplwin-assets"
ADOPT_CATALOG_ROOT = _ROOT / "corpus" / "catalogs"


def _adopt_catalog(name: str) -> Path:
    from simplwin_catalog.shipped_catalogs import SHIPPED_STOCK_SYMBOL_ROOT

    for root in (ADOPT_CATALOG_ROOT, SHIPPED_STOCK_SYMBOL_ROOT):
        path = root / name / "catalog.json"
        if path.is_file():
            return path
    raise ValueError(f"no such corpus catalog: {name!r}")


def _adopted_store(*, must_exist: bool = True) -> Path:
    store = _output_root().absolute() / ADOPTED_STORE_DIR
    if store.is_symlink():
        raise ValueError("the adopted-project store must not be a symlink")
    if must_exist and not (store / "registry.sqlite3").is_file():
        raise ValueError(
            "an output-root project resolves against this namespace's adopted-project "
            "store, which does not exist yet; create the project with adopt_program_project"
        )
    return store


def _project_file(rel_or_abs: str, *, suffixes: tuple[str, ...] = (".json",)) -> tuple[Path, bool]:
    try:
        return _safe_path(rel_or_abs, suffixes=suffixes), False
    except (FileNotFoundError, ValueError) as refusal:
        try:
            return _safe_output_file(rel_or_abs, suffixes=suffixes), True
        except ValueError:
            raise refusal from None


def _program_source(text: str) -> tuple[Path, bool]:
    if identity.is_program_handle(text.strip()):
        return _resolve_reference(text, suffixes=(".smw",))[0], True
    return _project_file(text.strip(), suffixes=(".smw",))[0], False


def _adoption_program(text: str) -> Path:
    """Adoption takes in the files beside the program, so an output qualifies only as its project's locked entry point."""

    text = text.strip()
    if identity.is_program_handle(text):
        return _resolve_reference(text, suffixes=(".smw",))[0]
    program, from_outputs = _project_file(text, suffixes=(".smw",))
    if from_outputs:
        from simplwin_project import ProjectLock, ProjectManifest, validate_project_lock_identity

        project = program.parent.parent
        try:
            manifest, lock = (_safe_output_file(str(project / name), suffixes=(".json",))
                              for name in ("simplwin.project.json", "simplwin.lock.json"))
            locked = validate_project_lock_identity(ProjectManifest.load(manifest), ProjectLock.load(lock), project)
        except ValueError:
            locked = {}
        if program.relative_to(project).as_posix() not in locked:
            raise ValueError(
                "an output program must be the unchanged entry point of a locked project in your outputs; pass the "
                "`program` that create_program_project returned, and an edited .smw as `entrypoint_source`"
            )
    return program


def _locked_project(
    project_manifest: str | None, project_lock: str | None, *, invalid: str | None = None,
) -> tuple[Path | None, Path | None, Path]:
    manifest = lock = None
    adopted: bool | None = None
    if project_manifest is not None:
        with _input_field(invalid, "project_manifest", "expected a readable project manifest in the corpus or your outputs"):
            manifest, adopted = _project_file(project_manifest)
    if project_lock is not None:
        with _input_field(invalid, "project_lock", "expected a readable project lock in the corpus or your outputs"):
            lock, lock_adopted = _project_file(project_lock)
        adopted = lock_adopted if adopted is None else adopted
    store_field = "project_manifest" if manifest is not None else "project_lock"
    with _input_field(invalid, store_field, "the adopted project's asset store is unavailable"):
        store = _adopted_store() if adopted else ASSET_STORE_ROOT
    return manifest, lock, store


def _safe_toolchain_path(rel_or_abs: str, *, must_be_dir: bool = False) -> Path:
    cand = Path(rel_or_abs)
    root = _toolchain().root
    p = (cand if cand.is_absolute() else (root / cand)).resolve()
    if root not in p.parents and p != root:
        raise ValueError(f"path escapes vendor toolchain root: {rel_or_abs!r}")
    if must_be_dir:
        if p.is_symlink() or not p.is_dir():
            raise FileNotFoundError(
                f"no such directory under vendor toolchain root: {rel_or_abs!r}"
            )
    elif p.is_symlink() or not p.is_file():
        raise FileNotFoundError(
            f"no such file under vendor toolchain root: {rel_or_abs!r}"
        )
    return p


def _safe_toolchain_roots(values: list[str] | None) -> list[str]:
    if not values:
        return []
    if len(values) > 32:
        raise ValueError("at most 32 search roots may be supplied")
    return [str(_safe_toolchain_path(v, must_be_dir=True)) for v in values]


def _preparation_roots(code: str, key: str, values: list[str]) -> list[str]:
    if not isinstance(values, list) or len(values) > 32:
        raise _refusal(code, input_errors={key: "expected a list of at most 32 directories"})
    with _input_field(code, key, "entries must name existing installation directories using at most 1024 bytes each"):
        for value in values:
            _bounded_discovery_text(value, key, 1024)
        return _safe_toolchain_roots(values)


def _safe_ir_lock_path(value: str, *, subject: str = "IR lock") -> Path:
    owner = output = None
    try:
        owner = _safe_toolchain_path(value)
    except (FileNotFoundError, ValueError) as refusal:
        owner_error = refusal
    try:
        output = _safe_output_file(value, suffixes=(".json",), create_namespace=False)
    except ValueError:
        pass
    if owner is not None and output is not None and owner != output:
        raise ValueError(f"{subject} name is ambiguous between installation inputs and caller outputs")
    if owner is not None or output is not None:
        return owner if owner is not None else output
    raise owner_error from None


def _safe_managed_lock_path(value: str) -> Path:
    return _safe_ir_lock_path(value, subject="managed lock")


def _safe_managed_roots(values: list[str] | None) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > 32:
        raise ValueError("managed roots must be a bounded list")
    from smw_parser.bounded_io import read_bounded

    result = []
    for value in values:
        _bounded_discovery_text(value, "managed root", 4096)
        owner = prepared = None
        try:
            owner = _safe_toolchain_path(value, must_be_dir=True)
        except (FileNotFoundError, ValueError):
            pass
        try:
            receipt_path = _safe_output_file(str(Path(value) / "preparation.json"), suffixes=(".json",), create_namespace=False)
            receipt = json.loads(read_bounded(receipt_path, maximum=1_048_576))
            lock_path = _safe_output_file(str(receipt_path.parent / "managed.lock.json"), suffixes=(".json",), create_namespace=False)
            lock_bytes = read_bounded(lock_path, maximum=1_048_576)
            if (
                receipt.get("schema_version") != "simplwin.managed-input-preparation/v1"
                or receipt.get("managed_lock_sha256") != hashlib.sha256(lock_bytes).hexdigest()
            ):
                raise ValueError("prepared managed input receipt differs from its lock")
            prepared = receipt_path.parent
        except (OSError, ValueError, AttributeError):
            pass
        if owner is not None and prepared is not None and owner != prepared:
            raise ValueError("managed root is ambiguous between installation inputs and caller outputs")
        if owner is None and prepared is None:
            raise ValueError("managed root must be an installation input or a prepared bundle in your output namespace")
        result.append(str(owner if owner is not None else prepared))
    return result


@mcp.tool()
def list_programs() -> list[dict[str, Any]]:
    """List every `.smw` the server can read with its `.sig` if present; returns paths relative to the programs folder.

    It is unbounded and shows the server's paths. For a large corpus, or when paths must not
    be shown, use `discover_programs`.
    """
    out: list[dict[str, Any]] = []
    # Apply corpus scope during enumeration because the listing itself discloses program paths.
    for smw in access.iter_visible(sorted(PROGRAMS_ROOT.rglob("*.smw")), PROGRAMS_ROOT):
        rel = smw.relative_to(PROGRAMS_ROOT)
        sig = _sibling_sig(smw)
        out.append(
            {
                "name": smw.stem,
                "smw": rel.as_posix(),
                "sig": sig.relative_to(PROGRAMS_ROOT).as_posix() if sig else None,
                "size_bytes": smw.stat().st_size,
            }
        )
    return out


PROGRAM_HANDLE_PREFIX = identity.PROGRAM_HANDLE_PREFIX

#: Bound page bytes as well as item count because display names have variable lengths.
DEFAULT_DISCOVERY_LIMIT = 50
MAX_DISCOVERY_LIMIT = 200
MAX_DISCOVERY_PAGE_BYTES = 65_536

_DISCOVERY_SCHEMA = "simplwin.mcp-program-discovery/v1"

#: Direct imports may use a development identity. Authenticated startup must establish a durable one.
_DISCOVERY_IDENTITY: identity.DeploymentIdentity | None = None
_DISCOVERY_IDENTITY_MUST_BE_DURABLE = False


def _establish_discovery_identity(
    *, require_durable: bool
) -> identity.DeploymentIdentity:
    """Resolve durable discovery identity before the transport serves its first request."""

    global _DISCOVERY_IDENTITY, _DISCOVERY_IDENTITY_MUST_BE_DURABLE
    resolved = identity.resolve(require_durable=require_durable)
    if require_durable:
        identity.require_durable(resolved)
    _DISCOVERY_IDENTITY_MUST_BE_DURABLE = require_durable
    _DISCOVERY_IDENTITY = resolved
    return resolved


def _discovery_identity() -> identity.DeploymentIdentity:
    """Recheck durability at use so authenticated requests cannot mint development handles."""

    resolved = _DISCOVERY_IDENTITY
    if resolved is None:
        resolved = _establish_discovery_identity(require_durable=False)
    if _DISCOVERY_IDENTITY_MUST_BE_DURABLE:
        identity.require_durable(resolved)
    return resolved


def _program_handle(programs_relative_posix: str) -> str:
    return _discovery_identity().program_handle(programs_relative_posix)


#: Disappearance is skippable. An invalid descriptor or denied access is an inspection failure.
_VANISHED_ERRNOS = frozenset((errno.ENOENT, errno.ENOTDIR, errno.ELOOP))
#: Windows reports a symlink loop as ERROR_CANT_RESOLVE_FILENAME, with `EINVAL` for an errno.
_WINERROR_CANT_RESOLVE_FILENAME = 1921


def _vanished(exc: OSError) -> bool:
    return exc.errno in _VANISHED_ERRNOS or getattr(exc, "winerror", None) == _WINERROR_CANT_RESOLVE_FILENAME


def _live_smw_stat(path: Path) -> tuple[Path, os.stat_result] | None:
    """None for a vanished or unconfined entry; other failures raise without owner paths."""

    try:
        resolved = path.resolve()
    except RuntimeError:
        return None
    except OSError as exc:
        if _vanished(exc):
            return None
        raise _path_free_oserror(exc) from None
    if PROGRAMS_ROOT not in resolved.parents and resolved != PROGRAMS_ROOT:
        return None
    try:
        result = resolved.stat()
    except OSError as exc:
        if _vanished(exc):
            return None
        raise _path_free_oserror(exc) from None
    if not stat_module.S_ISREG(result.st_mode):
        return None
    return resolved, result


def _visible_smw() -> list[tuple[str, Path]]:
    """Apply scope before counting, filtering or matching, since those operations also disclose corpus membership."""

    return [
        (smw.relative_to(PROGRAMS_ROOT).as_posix(), smw)
        for smw in access.iter_visible(
            sorted(PROGRAMS_ROOT.rglob("*.smw")), PROGRAMS_ROOT
        )
    ]


def _resolve_program_handle(handle: str) -> Path:
    deployment = _discovery_identity()
    for rel, smw in _visible_smw():
        if not deployment.accepts_program_handle(handle, rel):
            continue
        live = _live_smw_stat(smw)
        if live is None:
            break
        resolved, _metadata = live
        return access.require_corpus_path(resolved, PROGRAMS_ROOT)
    raise FileNotFoundError(f"no program is registered under handle {handle!r}")


def _discovery_scope() -> str:
    """Bind cursors to the authorization scope that produced their ordering."""

    context = access.current()
    if context is None:
        return "local"
    return context.principal.handle


def _encode_discovery_cursor(
    *, after: str, query: str, scope: str, key: identity.IdentityKey
) -> str:
    return _discovery_identity().mint_cursor(
        after=after, query=query, scope=scope, key=key
    )


def _decode_discovery_cursor(
    cursor: str, *, query: str, scope: str
) -> identity.CursorState:
    return _discovery_identity().open_cursor(cursor, query=query, scope=scope)


@mcp.tool()
def discover_programs(
    query: str | None = None,
    limit: int | None = None,
    cursor: str | None = None,
) -> dict[str, Any]:
    """List the programs this server can read, a page at a time; returns a `handle` for each to pass as `program` to other tools.

    `query` keeps programs whose file name or folder name contains it, ignoring case; the
    rest of the path is never matched. `limit` is 1 to 200 (default 50); a page can end
    sooner. For the next page pass `next_cursor` as `cursor` with the same `query`; a cursor expires
    after an hour. Programs sharing a name carry a `disambiguator` such as `1-of-2`.
    """

    normalized_query = (query or "").strip()
    scope = _discovery_scope()
    deployment = _discovery_identity()

    if limit is None:
        effective_limit = DEFAULT_DISCOVERY_LIMIT
    elif isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer")
    elif not (1 <= limit <= MAX_DISCOVERY_LIMIT):
        raise ValueError(f"limit must be between 1 and {MAX_DISCOVERY_LIMIT}")
    else:
        effective_limit = limit

    # Continue ordering under the key that minted the bookmark until the walk ends.
    after: str | None = None
    page_key = deployment.active
    if cursor is not None:
        state = _decode_discovery_cursor(cursor, query=normalized_query, scope=scope)
        after, page_key = state.after, state.key

    needle = normalized_query.lower()
    matches = [
        (deployment.handle_under(page_key, rel), smw.stem, smw)
        for rel, smw in _visible_smw()
        if not needle or needle in smw.stem.lower() or needle in PurePosixPath(rel).parent.name.lower()
    ]
    matches.sort(key=lambda item: item[0])
    # Count enumerated matches before per-page checks so large corpora do not require a stat per entry.
    total_matching = len(matches)

    # Assign disambiguators across the entire match set so page boundaries cannot change them.
    name_counts: dict[str, int] = {}
    for _handle, name, _smw in matches:
        name_counts[name] = name_counts.get(name, 0) + 1
    disambiguators: dict[str, str] = {}
    seen_of_name: dict[str, int] = {}
    for handle, name, _smw in matches:
        total = name_counts[name]
        if total > 1:
            seen_of_name[name] = seen_of_name.get(name, 0) + 1
            disambiguators[handle] = f"{seen_of_name[name]}-of-{total}"

    if after is not None:
        matches = [item for item in matches if item[0] > after]

    programs: list[dict[str, Any]] = []
    used_bytes = 0
    more = False
    for handle, name, smw in matches:
        if len(programs) >= effective_limit:
            more = True
            break
        # A program can vanish after enumeration; skip only an established disappearance or kind change.
        live = _live_smw_stat(smw)
        if live is None:
            continue
        _resolved, st = live
        # Discovery has no caller-supplied path that downstream error redaction could use.
        sig = _sibling_sig(smw, path_free_on_failure=True)
        item = {
            "handle": handle,
            "name": name,
            "size_bytes": st.st_size,
            "has_sig": sig is not None,
        }
        tag = disambiguators.get(handle)
        if tag is not None:
            item["disambiguator"] = tag
        item_bytes = len(json.dumps(item, ensure_ascii=False).encode("utf-8"))
        if programs and used_bytes + item_bytes > MAX_DISCOVERY_PAGE_BYTES:
            more = True
            break
        programs.append(item)
        used_bytes += item_bytes

    next_cursor = None
    if more and programs:
        next_cursor = _encode_discovery_cursor(
            after=programs[-1]["handle"],
            query=normalized_query,
            scope=scope,
            key=page_key,
        )

    result = {
        "schema_version": _DISCOVERY_SCHEMA,
        "programs": programs,
        "returned": len(programs),
        "total_matching": total_matching,
        "next_cursor": next_cursor,
    }
    if normalized_query and not total_matching:
        result["next"] = ("query matches program file and folder names, not the whole path; "
                          "call discover_programs without query to list every program")
    return result


@mcp.tool()
def server_release_identity() -> dict[str, Any]:
    """The source commit this server was built from, when it is known.

    `source_sha` is empty for an install that carries no stamp. Compare it
    with `simplwin version` on the CLI when both report one.
    """

    return dict(SOURCE_IDENTITY)


def _crestron_database() -> dict[str, Any] | None:
    """Promoted generation, last update result and serving folder generation, read per call."""

    from simplwin_project.crestron_update import read_status

    try:
        status = read_status(ASSET_STORE_ROOT)
    except OSError:
        return None
    if status is None:
        return None
    return {**status, "folder": _toolchain().report()}


@mcp.tool()
@_site_description
def server_connection_info(client_tools: SkipValidation[list[str] | None] = None) -> dict[str, Any]:
    """Call this first: returns what this connection can do and the next call for each job.

    `routes` (inspect, author, build, field, deploy) says whether each runs here, its tools,
    a `reason_code` when it cannot, and the next call or endpoint. A remote server reaches a
    site through its {text.route_name} node; a local field server uses the on-site LAN.
    Pass your tool names as `client_tools` to compare them with what this login is offered.
    """
    from mcp_server import guidance
    from mcp_server.access.context import request_metadata
    from simplwin_controller.field import configuration

    context = access.current()
    operations = sorted(context.principal.grant.operations) if context else list(access.OPERATIONS)
    configured = configuration().report()
    configured["processor_login_configured"] = bool(CRESTRON_USER and CRESTRON_PASS)
    if context is not None:
        configured["direct_hosts"] = None
    authorized = access.FIELD_LIVE in operations
    route_name = _SITE.mcp_text.route_name
    if not authorized:
        field_url = guidance.endpoints()["field"]
        location = f" at {field_url}" if field_url else ""
        next_step = (
            "Connect to a local field MCP started with --direct for this computer's LAN, "
            f"or use the operator MCP login{location} for {route_name}."
        )
    elif not configured["enabled"]:
        next_step = f"Start the local field MCP with --direct, or configure a {route_name} field server."
    elif configured["direct_lan"]:
        next_step = (
            "Use field_open with host, slot and program; omit node for this MCP computer's LAN. "
            f"No {route_name} connection is required."
        )
        if configured["node_proxy"]:
            next_step += f" Supply node only when selecting {route_name} instead."
        if configured["direct_hosts"] is not None:
            next_step += " field.direct_hosts lists the hosts this server may open."
    else:
        next_step = f"Use field_open with the {route_name} site node, host, slot and program."
    routes = _connection_routes()
    if authorized and "field_open" not in routes["field"]["tools"]:
        next_step = routes["field"]["next"]
    elif routes["field"]["available"] and "field_home_log" in routes["field"]["tools"]:
        next_step += " For Crestron Home use field_home_log with the host and the same route, without a program or slot."
    report = {
        "schema_version": "simplwin.mcp-connection/v1",
        "release": dict(SOURCE_IDENTITY),
        "access_mode": access.AUTHENTICATED if context else access.LOCAL_ONLY,
        "subject": context.principal.subject if context else "local-operator",
        "operations": operations,
        "targets": [target.to_dict() for target in context.principal.grant.targets] if context else [],
        "routes": routes,
        "crestron_database": _crestron_database(),
        "field": {**configured, "authorized": authorized,
                  "available": configured["enabled"] and authorized,
                  "tools": routes["field"]["tools"] if authorized else [],
                  "next": next_step},
        "guides": {"start": "simpl://start", "diagnose": "simpl://diagnose",
                   "failed_call": "explain_call(call_id)"},
        "diagnostics": {k: v for k, v in request_metadata().items() if k in ("call_id", "session_id", "client_name", "client_version")},
    }
    if client_tools is not None:
        try:
            report["client_inventory"] = guidance.client_inventory(
                _offered_tools(), client_tools, source_sha=SOURCE_IDENTITY["source_sha"],
            )
        except ValueError:
            raise _refusal("client-tools-invalid") from None
    return report


def _existing_output_root() -> Path | None:
    """This caller's output namespace when it already exists; reading never creates it."""

    root = OUTPUT_ROOT
    context = access.current()
    if context is not None:
        root = root / context.output_namespace
    if root.is_symlink() or not root.is_dir():
        return None
    return root.resolve()


@mcp.tool()
def explain_call(
    call_id: SkipValidation[str], section: SkipValidation[str] = "summary",
    offset: SkipValidation[int] = 0, length: SkipValidation[int] = 4096,
    expected_report_sha256: SkipValidation[str | None] = None,
) -> dict[str, Any]:
    """Re-read a finished call by its ID; returns its terminal status, reason, stage and report; nothing runs again.

    Results carry `terminal.call_id`. A refusal ends in `[call_id ...]` only when it starts
    with a hyphenated code such as `build-inputs-invalid`.
    Name a listed section or "report", follow `next_offset` and pass the report's sha256 as
    `expected_report_sha256`. Only the login that made a call can read its report.
    """
    from mcp_server import receipts
    from mcp_server.access.context import request_metadata
    from mcp_server.report_pages import validate_query

    try:
        if not receipts.valid_call_id(call_id):
            raise ValueError("call_id")
        validate_query(section, offset, length, expected_report_sha256)
    except (ValueError, TypeError):
        raise _refusal("explain-call-fields-invalid") from None
    root = _existing_output_root()
    try:
        prepared = receipts.load(root, call_id) if root is not None else None
    except (OSError, ValueError, KeyError, TypeError):
        prepared = None
    if prepared is not None:
        try:
            return prepared.response(
                section=section, offset=offset, length=length, expected_sha256=expected_report_sha256,
            )
        except ValueError:
            raise _refusal("explain-call-section-invalid") from None
    session_id = request_metadata().get("session_id")
    # Without a session an authenticated caller has nothing tying a logged call to itself.
    event = (
        None if access.current() is not None and session_id is None
        else receipts.RECENT_CALLS.get(call_id, session_id=session_id)
    )
    if event is None:
        raise _refusal(
            f"{receipts.CALL_UNKNOWN}: no record of that call for this login or session. "
            "Receipts are kept per login; other calls are kept only for the current session."
        )
    if section != "summary":
        raise _refusal("explain-call-section-invalid")
    return receipts.explanation(call_id, event)


def _field_owner() -> str:
    from mcp_server.access.context import request_metadata

    context = access.current()
    handle = context.principal.handle if context else "local"
    return handle + ":" + request_metadata().get("session_id", "local")


def _field_sessions():
    from simplwin_controller.field import sessions

    return sessions()


def _field_target(host: str, slot: int) -> None:
    access.require_target_host(host)
    context = access.current()
    if context:
        context.require_slot(host, slot)


FIELD_PATH_ESCAPES = "FIELD-PATH-ESCAPES-ROOTS"
FIELD_PATH_FOREIGN = "FIELD-PATH-FOREIGN-OUTPUT"
FIELD_PATH_SYMLINK = "FIELD-PATH-SYMLINK"
FIELD_PATH_MISSING = "FIELD-PATH-NOT-FOUND"


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _field_owned_file(text: str, *, suffixes: tuple[str, ...]) -> Path | None:
    """This caller's own output file, or None when `text` is a handle or a programs-root path."""

    text = str(text).strip()
    if identity.is_program_handle(text):
        return None
    candidate = Path(text)
    root = _output_root().resolve()
    context = access.current()
    configured = OUTPUT_ROOT / context.output_namespace if context else OUTPUT_ROOT
    own = (root, configured.absolute())
    shared = (OUTPUT_ROOT.resolve(), OUTPUT_ROOT.absolute())
    if candidate.is_absolute():
        normal = Path(os.path.normpath(candidate))
        if not any(_within(normal, base) for base in (*own, *shared)):
            if not _within(candidate.resolve(), PROGRAMS_ROOT):
                raise ValueError(
                    f"{FIELD_PATH_ESCAPES}: {text!r} is outside the programs root and "
                    "this caller's output root"
                )
            return None
    else:
        in_programs = (PROGRAMS_ROOT / candidate).resolve()
        if _within(in_programs, PROGRAMS_ROOT) and in_programs.exists():
            return None
        normal = Path(os.path.normpath(root / candidate))
    base = next((base for base in own if _within(normal, base)), None)
    if base is None:
        if any(_within(normal, base) for base in shared):
            raise ValueError(
                f"{FIELD_PATH_FOREIGN}: {text!r} is in another caller's output namespace; "
                "name a file this caller published"
            )
        raise ValueError(
            f"{FIELD_PATH_ESCAPES}: {text!r} is outside the programs root and "
            "this caller's output root"
        )
    path = root
    for part in normal.relative_to(base).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"{FIELD_PATH_SYMLINK}: {text!r} passes through a symlink")
    if not path.is_file() or path.resolve() != path:
        raise FileNotFoundError(
            f"{FIELD_PATH_MISSING}: no such file in the programs root or this caller's "
            f"output root: {text!r}; name a corpus program by its discover_programs handle"
        )
    if path.suffix.lower() not in suffixes:
        raise ValueError(f"expected one of {suffixes}, got {path.suffix!r}")
    return path


def _field_owned_sibling(path: Path, suffix: str) -> Path | None:
    sibling = path.with_suffix(suffix)
    if sibling.is_symlink():
        raise ValueError(f"{FIELD_PATH_SYMLINK}: the {suffix} beside the program is a symlink")
    return sibling if sibling.is_file() else None


def _field_program(program: str, vendor_sig: str | None) -> tuple[Path, Path, bool]:
    owned = _field_owned_file(program, suffixes=(".smw", ".sig"))
    if owned is None:
        resolved = _resolve_program(program)
        smw, sig, is_handle = resolved["smw"], resolved["sig"], resolved["is_handle"]
    elif owned.suffix.lower() == ".sig":
        smw, sig, is_handle = _field_owned_sibling(owned, ".smw"), owned, False
    else:
        smw, is_handle = owned, False
        sig = None if vendor_sig else _field_owned_sibling(owned, ".sig")
    if smw is None:
        raise ValueError("FIELD-SOURCE-REQUIRED: select the program's SMW")
    if vendor_sig:
        sig = _field_owned_file(vendor_sig, suffixes=(".sig",)) or _binding_input(vendor_sig, suffix=".sig")
    if sig is None:
        raise ValueError("FIELD-SIG-REQUIRED: supply the running program's SIG file")
    return smw, sig, is_handle


@mcp.tool()
@_site_description
def field_open(
    host: str, slot: StrictInt, program: str, output_name: str | None = None,
    node: str | None = None, vendor_sig: str | None = None,
    port: StrictInt = 22, accept_host_key: str | None = None,
) -> dict[str, Any]:
    """Open a field SSH session to a running processor; returns a `session_id` for `field_probe` and the running program's identity.

    `program` is the running `.smw`: a `discover_programs` handle, or an adopted project's
    `<project>/Program/<name>.smw` with `vendor_sig` naming its build's `.sig`; compare the
    reported identity with it. Omit `node` on a server started with --direct; a remote
    server needs the site's {text.route_name} `node`. An unknown host key returns its
    fingerprint: confirm the target, then pass it as `accept_host_key`.
    """
    from simplwin_controller.field import configuration

    _field_target(host, slot)
    config = configuration()
    config.route(host, node)
    if TARGET_POLICIES:
        _, policy = _host_policy(host)
        _check_policy_slot(host, slot)
        if port != policy.port or node is not None:
            raise ValueError("use the configured target route and policy port for field access")
    smw, sig, is_handle = _field_program(program, vendor_sig)
    return _diagnose(is_handle, _field_sessions().open,
        owner=_field_owner(), host=host, slot=slot, source=smw, vendor_sig=sig,
        output=_new_output(output_name or f"field-{secrets.token_hex(8)}"), config=config, node=node,
        port=port, username=CRESTRON_USER, password=_require_pass(), accept_host_key=accept_host_key,
    )


@mcp.tool()
def field_probe(
    host: str, slot: int, session_id: str, read: list[str] | None = None,
    stimulus: list[dict[str, Any]] | None = None,
    acknowledge_unverified_source: StrictBool = False, settle_ms: int = 250,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Read or drive named signals over a `field_open` session; returns the values and, for writes, whether each was restored.

    `stimulus` entries are {name, type, value}: digital 0/1, analog 0 to 65535 or serial
    text. A write needs operator approval, `authorize_live=true` and
    `acknowledge_unverified_source=true`, stating that the session's `.sig`
    belongs to the program `field_open` saw. Restoring a signal does not undo what the
    equipment did; after a dropped connection, read the restoration result first. Reuse
    `session_id`, then call `field_close`.
    """
    if stimulus:
        _require_live_approval(authorize_live)
    _field_target(host, slot)
    return _field_sessions().probe(session_id, owner=_field_owner(), host=host, slot=slot,
        read=read or [], stimulus=stimulus or [], acknowledge_unverified_source=acknowledge_unverified_source,
        settle_ms=settle_ms)


@mcp.tool()
def field_close(host: str, slot: int, session_id: str) -> dict[str, Any]:
    """Close this client's field SSH session and retain its diagnostic transcript."""
    _field_target(host, slot)
    return _field_sessions().close(session_id, owner=_field_owner(), host=host, slot=slot)


def _home_log_capture(call_id: str) -> Path:
    from mcp_server import receipts
    from mcp_server.access.errors import OPERATION_NOT_GRANTED
    from simplwin_home.logs import CAPTURE_FILE

    context = access.current()
    if context and not context.principal.grant.permits_operation(access.FIELD_LIVE):
        raise access.AccessDenied(OPERATION_NOT_GRANTED, "reopening processor logs requires field-live")
    root = _existing_output_root()
    folder = root / f"home-logs-{call_id}" if root and receipts.valid_call_id(call_id) else None
    if folder is None or folder.is_symlink() or not (folder / CAPTURE_FILE).is_file():
        raise ValueError("LOG-CAPTURE-NOT-FOUND: give a call_id field_home_log returned to this caller")
    return folder


@mcp.tool()
def home_log_read(
    call_id: str | None = None, path: str | None = None, file_name: str | None = None, today: StrictBool = False,
    dates: list[str] | None = None, from_date: str | None = None, to_date: str | None = None,
    since: str | None = None, until: str | None = None, kinds: list[str] | None = None,
    contains: str | None = None, limit: StrictInt = 50, offset: StrictInt = 0,
    newest_first: StrictBool = False, list_only: StrictBool = False, trace_details: StrictBool = False,
    console: StrictBool = False,
) -> dict[str, Any]:
    """Search saved Crestron Home logs for schedules, buttons, macros, scenes, errors or trace records. Contacts nothing.

    Give either `call_id` from `field_home_log` or `path` under the programs root.
    For every redacted line in a capture use call_id, file_name, offset and limit alone.
    Dates are YYYY-MM-DD (`dates`, or `from_date` with
    `to_date`); `since`/`until` are HH:MM[:SS] or YYYY-MM-DDTHH:MM[:SS] in processor local
    time. Default kinds are schedule-registered, schedule-fired, button, macro, macro-step,
    macro-finished, scene-recall and error. Use kinds=["timeline"] for the default
    events plus trace in log order. Use other for unclassified lines.
    `kinds=["trace"]` combines event-logic, condition (IF result), operation-attempt,
    operation-executed, room-dnd (Do Not Disturb), room-state-event, callback, event-ref and feedback-ref.
    For a single saved YYYY-MM-DD.log Home console transcript use path and console=true.
    It returns recognized INFO traces with milliseconds for console output and whole
    seconds for application listings. A listing row has console_format="application-list".
    Use trace_details=true only in private for names, IF operands and route arguments.
    With no kinds it selects trace. A target type does not identify a specific device.
    Request individual kinds or mix them with ordinary records. Do not infer the caller
    from timing or a device response from execution. Page with `offset` from `next_offset`.
    """
    from simplwin_home.logs import build_query, read_saved

    if (call_id is None) == (path is None):
        raise ValueError("choose one of call_id or path")
    if console and call_id is not None:
        raise ValueError("console requires a saved transcript path")
    query = build_query(
        today=today, dates=dates, from_date=from_date, to_date=to_date, since=since, until=until,
        kinds=kinds, contains=contains, limit=limit, offset=offset, newest_first=newest_first, trace_details=trace_details,
        console=console,
    )
    if call_id is not None:
        return read_saved(
            [_home_log_capture(call_id)], query, list_only=list_only, now=time.time(),
            authorize_target=lambda host: access.require_target_host(host, home_logs=True), file_name=file_name,
        )
    if file_name is not None:
        raise ValueError("file_name requires call_id")

    def permit(child: Path) -> None:
        access.require_corpus_path(child, PROGRAMS_ROOT)

    return read_saved([_safe_path(path)], query, list_only=list_only, now=time.time(), permit=permit)


def _home_map(path: str) -> Path:
    try:
        # Check the grant first. Otherwise a missing file and a file outside the grant refuse differently.
        target = (PROGRAMS_ROOT / path).resolve()
        if target.is_relative_to(PROGRAMS_ROOT):
            access.require_corpus_path(target, PROGRAMS_ROOT)
        return _safe_path(path, suffixes=(".json",))
    except access.AccessDenied:
        raise
    except (OSError, RuntimeError):
        # These name the server's absolute path. Python 3.12 raises RuntimeError for a symlink loop.
        raise ValueError(
            f"MAP-FILE-ABSENT: no readable map at {path!r:.200} under the programs root. "
            "Ask the server operator to place it there"
        ) from None


@mcp.tool()
def home_map_read(
    path: str, view: Literal["items", "callers", "actions", "gaps"] = "items", item_id: str | None = None,
    label: str | None = None, kind: str | None = None, room: str | None = None,
    native_id: str | StrictInt | None = None, limit: StrictInt = 50, offset: StrictInt = 0,
) -> dict[str, Any]:
    """Find what is configured to run a Crestron Home scene, or what a button runs, in a saved Setup map. Contacts nothing.

    `path` is a JSON map under the programs root that someone recorded by hand from Home Setup.
    view="items" lists items or finds them by `item_id`, `label`, `kind`, `room` or `native_id`, an
    ID that Home displayed or logged such as a scene_id. Kinds are button, schedule, event,
    quick-action, sequence, scene and device. view="callers" returns each configured step that
    leads to one item, with its path from the button, schedule or event. view="actions" outlines
    what one item runs. Both take `item_id`, or a `label` with `kind` or `room` if it repeats.
    Cite item IDs because labels repeat. `exhaustive` is false when the map leaves something open.
    Report the `gaps` before saying nothing else runs an item. They stop after the first few, and
    view="gaps" pages through every one in the map. In a list of items, `unrecorded_count` is how
    many might match but have no room or native ID recorded. Each row cites `evidence` by ID.
    The map shows configuration when it was recorded. It cannot identify what ran a scene.
    Page with `offset` from `next_offset`.
    """
    from simplwin_home.setup_queries import read_map

    return read_map(_home_map(path), view, item_id=item_id, label=label, kind=kind, room=room, native_id=native_id,
                    limit=limit, offset=offset, root=PROGRAMS_ROOT)


@mcp.tool()
def home_map_diff(
    before: str, after: str, limit: StrictInt = 50, offset: StrictInt = 0,
) -> dict[str, Any]:
    """List what changed between two saved Crestron Home Setup maps of one system. Contacts nothing.

    `before` is the older JSON map and `after` the newer one, both under the programs root. Items
    match by ID. Each change has `before`, `after` and the `evidence` from each map. When
    `established` is false, one map left that fact open and the difference may come from the
    recording. A map cannot show who made a change or when. Report the `gaps` when `exhaustive`
    is false. Page with `offset` from `next_offset`.
    """
    from simplwin_home.setup_queries import compare_maps

    older, newer = _home_map(before), _home_map(after)
    return compare_maps(older, newer, limit=limit, offset=offset, root=PROGRAMS_ROOT)


@mcp.tool()
@_site_description
def field_home_log(
    host: str, today: StrictBool = False, dates: list[str] | None = None,
    from_date: str | None = None, to_date: str | None = None, since: str | None = None,
    until: str | None = None, kinds: list[str] | None = None, contains: str | None = None,
    limit: StrictInt = 50, offset: StrictInt = 0, newest_first: StrictBool = False,
    list_only: StrictBool = False, node: str | None = None,
    port: StrictInt = 22, accept_host_key: str | None = None, trace_details: StrictBool = False,
    watch_seconds: StrictInt | None = None, refresh_log: StrictBool = False,
) -> dict[str, Any]:
    """Read Crestron Home diagnostic logs in one field session. No program or slot is needed.

    Reads today's log unless dates are given. Use kinds=["timeline"] to see button presses,
    schedules, scene recalls and trace records together. Use home_log_read filters, including
    `kinds=["trace"]` for event logic, IF results, native operations, room Do Not
    Disturb changes and callbacks. Use trace_details=true only in private for names,
    IF operands and route arguments. Set watch_seconds (1 to 60) to return only lines
    appended during a bounded watch. It returns when finished and starts no subscriptions.
    Watch line numbers are relative to the capture. A quiet watch can mean delayed logging.
    The default uses SFTP only. With an explicit home_log_refresh target grant and Program 0
    command support already enabled, refresh_log=true requests one filtered console listing
    before reading the current log or ending a watch. This can surface buffered records.
    An acknowledgement does not prove all events reached disk. Never change controller
    settings or retry after an uncertain result.
    `list_only` returns the available files. Otherwise the reply's `call_id` names a
    private copy: page it with `home_log_read`, without another login. Omit `node` on a
    server started with --direct; a remote server needs the site's {text.route_name}
    `node`. An unknown host key returns its fingerprint: confirm the target, then pass it
    as `accept_host_key`. After a refused login, do not retry.
    """
    from simplwin_controller.field import configuration
    from simplwin_home.log_fetch import DEADLINE_SECONDS, fetch_logs
    from simplwin_home.log_watch import validate_fetch
    from simplwin_home.logs import build_query
    from simplwin_session.route import bind_route
    from simplwin_session.transports import connect_field_file_client, validated_ssh_factory

    query = build_query(
        today=today, dates=dates, from_date=from_date, to_date=to_date, since=since, until=until,
        kinds=kinds, contains=contains, limit=limit, offset=offset, newest_first=newest_first, trace_details=trace_details,
    )
    validate_fetch(query, watch_seconds, list_only=list_only, deadline=DEADLINE_SECONDS, stream=False, refresh=refresh_log)
    access.require_target_host(host, home_logs=True, home_log_refresh=refresh_log)
    config = configuration()
    route = config.route(host, node)
    if TARGET_POLICIES:
        _, policy = _host_policy(host)
        if port != policy.port or node is not None:
            raise ValueError("use the configured target route and policy port for field access")
    if not 1 <= port <= 65535:
        raise ValueError("FIELD-TARGET-INVALID: select a valid SSH port")
    if accept_host_key is not None and not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", accept_host_key):
        raise ValueError("FIELD-HOST-KEY-INVALID: accept_host_key must be the displayed SHA256 fingerprint")
    password = _require_pass()
    capture = None
    if not list_only:
        call_id = _call_id()
        capture = _new_output(f"home-logs-{call_id}")
        capture.parent.mkdir(parents=True, exist_ok=True)

    options = dict(username=CRESTRON_USER, password=password, known_hosts=config.known_hosts,
                   timeout=8.0, route=route, field_host_key=accept_host_key)
    if refresh_log:
        connect = validated_ssh_factory(host, port, identity_file=None, field_enrollment=True, **options)
    else:
        def connect():
            return connect_field_file_client(host, port, **options)

    with bind_route(host, route):
        report = fetch_logs(
            host=host, port=port, query=query, factory=connect, list_only=list_only,
            capture=capture, secrets=(password,), watch_seconds=watch_seconds, refresh_log=refresh_log,
        )
    if capture is not None:
        report["call_id"] = call_id
    return report


@mcp.tool()
def controller_capabilities(
    provider: str | None = None, status: str | None = None
) -> list[dict[str, Any]]:
    """List native product capabilities with their actual executable route."""

    return [{**row, "mcp_access": _capability_access(row["id"])}
            for row in controller.list_capabilities(provider=provider, status=status)]


def _capability_access(capability_id: str) -> dict[str, Any]:
    context = access.current()
    registered = [row["token"] for row in controller.registry.raw["surfaces"]
                  if row["kind"] == "mcp-tool" and row["capability_id"] == capability_id and row["token"] not in _WITHDRAWN_TOOLS]
    if TARGET_POLICIES:
        registered = [name for name in registered if name not in POLICY_UNBINDABLE_TOOLS]
    if os.environ.get("SIMPLWIN_FIELD_ONLY") == "1":
        registered = [name for name in registered if name in FIELD_ONLY_TOOLS]
    offered = access.visible_tools(context.principal, registered) if context else registered
    field_enabled = os.environ.get("SIMPLWIN_FIELD_ENABLED") == "1"
    configured = [name for name in offered if not name.startswith("field_") or field_enabled]
    return {
        "tools": sorted(configured),
        "access_filtered": sorted(set(registered) - set(offered)),
        "not_configured": sorted(set(offered) - set(configured)),
        "connection_info_tool": "server_connection_info",
    }


def _processor_swap_report(payload: dict[str, Any]) -> dict[str, Any]:
    from simplwin_controller.adapters import processor_swap_refusal

    result = controller.execute("processor.swap.plan", payload)
    if not result.success:
        raise ToolError(processor_swap_refusal(result.reason))
    return dict(result.data)


@mcp.tool()
def processor_swap_request_schema() -> dict[str, Any]:
    """Discover the strict offline CP3-to-PRO4 packet; no live actions are available."""

    try:
        return _processor_swap_report({"action": "schema"})
    except ToolError:
        raise
    except Exception:
        raise ToolError("SWAP-PACKET-INVALID") from None


@mcp.tool()
def plan_processor_swap(
    program: SkipValidation[str], packet: SkipValidation[dict[str, Any]]
) -> dict[str, Any]:
    """Bind declarations to authorized source and list offline requirements, without execution authority."""

    try:
        if not isinstance(program, str) or not program or len(program) > 1024:
            raise ToolError("SWAP-PACKET-INVALID")
        source, _reference, _is_handle = _resolve_reference(program, suffixes=(".smw",))
        return _processor_swap_report({"action": "plan", "source": str(source), "packet": packet})
    except ToolError:
        raise
    except Exception:
        raise ToolError("SWAP-SOURCE-UNAVAILABLE") from None


@mcp.tool()
def controller_route(capability_id: str) -> dict[str, Any]:
    """Explain exactly how one capability would execute on this MCP host."""

    try:
        route = controller.describe_route(capability_id)
    except RegistryError as exc:
        raise ValueError(f"{exc}; controller_capabilities lists every capability_id") from None
    return {**route.to_dict(), "mcp_access": _capability_access(capability_id)}


class _ControllerFailure(RuntimeError):
    """A capability that ended without a report; `result_kind` is its fixed class."""

    def __init__(self, message: str, result_kind: str, reason: str) -> None:
        super().__init__(message)
        self.result_kind = result_kind
        self.reason = reason


def _controller_data(
    capability_id: str,
    payload: dict[str, Any],
    *,
    allow_failure_report: bool = False,
    redact_owner_paths: bool = False,
) -> dict[str, Any]:
    outcome = controller.execute(capability_id, payload)
    if not outcome.success and not (allow_failure_report and outcome.data):
        reason = (
            _redact_owner_paths(
                outcome.reason, *_extract_owner_paths(*payload.values())
            )
            if redact_owner_paths
            else outcome.reason
        )
        raise _ControllerFailure(
            f"{capability_id} failed: {outcome.result_kind}: {reason}", outcome.result_kind, reason
        )
    return dict(outcome.data)


def _controller_report(
    capability_id: str, payload: dict[str, Any], *, tool: str, invalid: str,
    field_errors: Mapping[str, tuple[str, str]] | None = None, allow_failure_report: bool = True,
) -> dict[str, Any]:
    try:
        return _controller_data(
            capability_id, payload, allow_failure_report=allow_failure_report, redact_owner_paths=True,
        )
    except _ControllerFailure as failure:
        if failure.result_kind == "invalid_input":
            field, reason = (field_errors or {}).get(failure.reason, ("arguments", "could not validate the resolved inputs"))
            raise _refusal(invalid, failure, input_errors={field: reason}) from None
        raise _refusal(
            f"run-ended-without-report: {tool} stopped with {failure.result_kind} and returned "
            "no result. The operator can trace this call by its ID.",
            failure, stage="execution",
        ) from None


def _redact_owner_paths_deep(value: Any, *paths: str) -> Any:
    if isinstance(value, str):
        return _redact_owner_paths(value, *paths)
    if isinstance(value, list):
        return [_redact_owner_paths_deep(item, *paths) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_owner_paths_deep(item, *paths) for item in value)
    if isinstance(value, dict):
        return {
            key: _redact_owner_paths_deep(item, *paths) for key, item in value.items()
        }
    return value


def _execute_with_redaction(
    capability_id: str, payload: dict[str, Any], *, is_handle: bool
) -> dict[str, Any]:
    outcome = controller.execute(capability_id, payload, authorize_live=True)
    result = outcome.to_dict()
    if is_handle:
        owner_paths = _extract_owner_paths(*payload.values())
        result["reason"] = _redact_owner_paths(result["reason"], *owner_paths)
        result["data"] = _redact_owner_paths_deep(result["data"], *owner_paths)
    return result


@mcp.tool()
def corpus_index(
    roots: list[str],
    index_id: str,
    output_name: str,
    merge_index: str | None = None,
) -> dict[str, Any]:
    """Scan authorized program-root directories into a content-addressed corpus
    index. `roots` are directories under the programs root;
    `output_name` is a new `.json` file under the server's output root, and
    the returned report is digest-only -- no source path ever appears in it.
    Pass a previously built `merge_index` to extend it incrementally rather
    than re-scanning known objects.
    """

    resolved_roots = [str(_safe_path(root)) for root in roots]
    output = _new_output_index(output_name)
    merge = (
        str(_safe_output_file(merge_index, suffixes=(".json",)))
        if merge_index is not None
        else None
    )
    return _controller_data(
        "program.corpus.query",
        {
            "action": "index",
            "roots": resolved_roots,
            "index_id": index_id,
            "output": str(output),
            "merge_index": merge,
        },
    )


@mcp.tool()
def corpus_query(
    index_path: str,
    action: str,
    source_roots: list[str] | None = None,
    kind: str | None = None,
    identifier: str | None = None,
    smc: int | None = None,
    pin: str | None = None,
    digests: list[str] | None = None,
    reveal_paths: bool = False,
) -> dict[str, Any]:
    """Query a corpus index built by `corpus_index`; returns the result of one `action`.

    `occurrence`: symbol, module and device counts. `compare-parameters` or
    `compare-wiring`: one SmC family across programs, re-read from `source_roots`. `cues`:
    ranked name guesses for one SmC pin, not catalog truth. Paths are hidden unless
    `reveal_paths=true`; the values shown are still real corpus content.
    """

    index = _safe_output_file(index_path, suffixes=(".json",))
    payload: dict[str, Any] = {
        "action": action,
        "index": str(index),
        "reveal_paths": reveal_paths,
    }
    if source_roots is not None:
        payload["source_roots"] = [str(_safe_path(root)) for root in source_roots]
    if kind is not None:
        payload["kind"] = kind
    if identifier is not None:
        payload["identifier"] = identifier
    if smc is not None:
        payload["smc"] = smc
    if pin is not None:
        payload["pin"] = pin
    if digests is not None:
        payload["digests"] = digests
    return _controller_data("program.corpus.query", payload)


@mcp.tool()
def corpus_report(
    index_path: str,
    smc: int,
    pin: str | None = None,
    source_roots: list[str] | None = None,
    digests: list[str] | None = None,
    reveal_paths: bool = False,
) -> dict[str, Any]:
    """Report one SmC family across a corpus index: occurrences always, parameter and wiring comparisons with `source_roots`, and ranked cue guesses with `source_roots` and `pin`; returns all parts from one index load.

    Paths are left out unless `reveal_paths=true`, but parameter values, wiring and cue names
    are real corpus content and may be sensitive.
    """

    index = _safe_output_file(index_path, suffixes=(".json",))
    payload: dict[str, Any] = {
        "action": "report",
        "index": str(index),
        "smc": smc,
        "reveal_paths": reveal_paths,
    }
    if pin is not None:
        payload["pin"] = pin
    if source_roots is not None:
        payload["source_roots"] = [str(_safe_path(root)) for root in source_roots]
    if digests is not None:
        payload["digests"] = digests
    return _controller_data("program.corpus.query", payload)


@mcp.tool()
def resolve_project(project_manifest: str, output_name: str) -> dict[str, Any]:
    """Resolve a project manifest under the programs folder into a lock; publishes it as the new file `output_name` (a `.json` name) and returns its `lock_path`.

    Dependencies resolve only from the locked catalogs. Pass `lock_path` as `project_lock`
    to the tools that take one. An existing file is never replaced.
    """

    manifest_path, _, store = _locked_project(project_manifest, None)
    output = _new_output_index(output_name)
    return _controller_data(
        "project.resolve",
        {
            "store": str(store),
            "manifest": str(manifest_path),
            "output": str(output),
        },
    )


@mcp.tool()
def project_doctor(project_manifest: str, offline: bool = True) -> dict[str, Any]:
    """Validate a project and its complete locked asset closure.

    Checks asset availability and source CED GUIDs, smart-object ids and fixed
    pin counts against the locked graphics definitions. `project_manifest` may
    belong to the programs root or this caller's adopted output project.
    Offline mode requires locally available build assets.
    """

    manifest_path, _, store = _locked_project(project_manifest, None)
    return _controller_data(
        "project.doctor",
        {
            "store": str(store),
            "manifest": str(manifest_path),
            "offline": offline,
        },
        allow_failure_report=True,
    )


@mcp.tool()
def program_input_references(
    program: SkipValidation[str],
    project_manifest: SkipValidation[str | None] = None,
    project_lock: SkipValidation[str | None] = None,
    entrypoint: SkipValidation[str | None] = None,
    section: SkipValidation[str] = "summary",
    limit: SkipValidation[int] = bounded_discovery.DEFAULT_LIMIT,
    cursor: SkipValidation[str | None] = None,
) -> dict[str, Any]:
    """List the external files a program declares (modules, panel SGD paths, IR drivers, file parameters); returns a summary, then pages.

    Start with `section="summary"`, then page `references` or `diagnostics`. With
    `project_manifest` and `project_lock` it also resolves the locked files. It searches no
    folder a reference names.
    """
    def inspect() -> dict[str, Any]:
        bounded_discovery.validate_limit(limit)
        _bounded_discovery_text(program, "program", 1024)
        for value, label in ((project_manifest, "project_manifest"), (project_lock, "project_lock"), (entrypoint, "entrypoint")):
            if value is not None:
                _bounded_discovery_text(value, label, 1024)
        if not isinstance(section, str) or section not in {"summary", "references", "diagnostics"}:
            raise ValueError("unknown input reference section")
        if (project_manifest is None) != (project_lock is None):
            raise ValueError("project manifest and lock must be supplied together")
        if cursor is not None:
            _bounded_discovery_text(cursor, "cursor", 8192)
        source, _, _ = _resolve_reference(program, suffixes=(".smw",))
        payload = {"path": str(source)}
        if project_manifest is not None:
            manifest, lock, store = _locked_project(project_manifest, project_lock)
            payload.update(manifest=str(manifest), lock=str(lock), store=str(store))
        if entrypoint is not None:
            payload["entrypoint"] = entrypoint
        report = _controller_data("program.inputs.inspect", payload, redact_owner_paths=True)
        overview = {key: report[key] for key in ("source_sha256", "project", "summary", "coverage", "claims", "graphics")}
        rows = [{"index": 0, **overview}] if section == "summary" else report[section]
        snapshot = report["snapshot_sha256"]
        query = hashlib.sha256(json.dumps(
            [program, project_manifest, project_lock, entrypoint], separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        resource = "program-input-references"
        after, key = _collection_cursor_state(
            cursor, resource=resource, snapshot=snapshot, query=query, section=section,
        )
        return bounded_discovery.page_collection(
            schema_version="simplwin.input-references-page/v1", projection="input_references",
            section=section, query=query, snapshot_sha256=snapshot, rows=rows, limit=limit, after=after,
            mint_cursor=_collection_cursor_minter(
                resource=resource, snapshot=snapshot, query=query, section=section, key=key,
            ),
        )
    return _bounded_discovery_call(inspect)


@mcp.tool()
def preflight_program_modules(
    project_manifest: SkipValidation[str],
    project_lock: SkipValidation[str],
    entrypoint: SkipValidation[str | None] = None,
    section: SkipValidation[str] = "summary",
    limit: SkipValidation[int] = bounded_discovery.DEFAULT_LIMIT,
    cursor: SkipValidation[str | None] = None,
) -> dict[str, Any]:
    """Check a locked project's module instances against their locked definitions; returns a summary, then pages of instances with handles, files, hashes and counts.

    Start with `section="summary"`, then page `section="instances"`. Only fixed plaintext
    UMC counts are checked. A match does not prove wiring, parameters, a build or behaviour.
    """

    def inspect() -> dict[str, Any]:
        bounded_discovery.validate_limit(limit)
        for value, label in ((project_manifest, "project_manifest"), (project_lock, "project_lock")):
            _bounded_discovery_text(value, label, 1024)
        if entrypoint is not None:
            _bounded_discovery_text(entrypoint, "entrypoint", 1024)
        if not isinstance(section, str) or section not in {"summary", "instances"}:
            raise ValueError("unknown module preflight section")
        if cursor is not None:
            _bounded_discovery_text(cursor, "cursor", 8192)
        manifest, lock, store = _locked_project(project_manifest, project_lock)
        payload = {"manifest": str(manifest), "lock": str(lock), "store": str(store)}
        if entrypoint is not None:
            payload["entrypoint"] = entrypoint
        report = _controller_data(
            "program.modules.preflight", payload,
            allow_failure_report=True, redact_owner_paths=True,
        )
        overview = {key: report[key] for key in ("success", "complete", "summary", "scope", "coverage", "claims", "project")}
        rows = [{"index": 0, **overview}] if section == "summary" else report["instances"]
        snapshot = report["snapshot_sha256"]
        query = hashlib.sha256(json.dumps(
            [project_manifest, project_lock, entrypoint], separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        resource = "program-module-preflight"
        after, key = _collection_cursor_state(
            cursor, resource=resource, snapshot=snapshot, query=query, section=section,
        )
        return bounded_discovery.page_collection(
            schema_version="simplwin.module-preflight-page/v1",
            projection="module_preflight", section=section, query=query,
            snapshot_sha256=snapshot, rows=rows, limit=limit, after=after,
            mint_cursor=_collection_cursor_minter(
                resource=resource, snapshot=snapshot, query=query, section=section, key=key,
            ),
            extra={"preflight_success": report["success"], "coverage_complete": report["complete"]},
        )

    return _bounded_discovery_call(inspect)


@mcp.tool()
def create_program_project(model: str, output_name: str, authorize_write: StrictBool = False) -> dict[str, Any]:
    """Create an empty locked project for one installed processor model without an existing program.

    `model` is the exact name in this server's Crestron database, such as "CP4N". A refused
    name lists near matches. `output_name` is a new folder in your outputs and also names the
    program. Set `authorize_write=true` to save it. The folder appears only after a native
    build of the program succeeds. Build files are not kept. Pass the returned `manifest` and
    `lock` paths unchanged to the edit, organize, build and archive tools. An apply tool saves
    a separate `.smw` and leaves this project empty. To build that edit, pass the returned
    `program` to `adopt_program_project` with the `.smw` as `entrypoint_source`, then use the
    `manifest` and `lock` it returns. `unproven` lists values the database does not state.
    SIMPL Windows may choose others for a new program.
    """
    from simplwin_authoring import new_project

    if authorize_write is not True:
        raise ValueError("create_program_project requires authorize_write=true")
    return new_project.create_program_project(
        model, _new_output(output_name), _adopted_store(must_exist=False), installation=ASSET_STORE_ROOT,
    )


@mcp.tool()
def adopt_program_project(
    program: str,
    output_name: str,
    gates: dict[str, str] | None = None,
    catalogs: list[str] | None = None,
    project_id: str | None = None,
    entrypoint_source: str | None = None,
    target_profile: str | None = None,
    library_entries: list[dict[str, str]] | None = None,
    libraries: list[dict[str, str]] | None = None,
    tables: str | None = None,
    runtime: str | None = None,
    ir_stock_archive: str | None = None,
    ir_stock_search_roots: list[str] | None = None,
    ir_user_search_roots: list[str] | None = None,
    target_policy: str | None = None,
    rollback_lpz_path: str | None = None,
    truth_table_scenario: str | None = None,
    splus_user_root: str | None = None,
    original_source_path: str | None = None,
    user_module_root: str | None = None,
    smpwin_ini: str | None = None,
) -> dict[str, Any]:
    """Copy a program into a new locked project in the directory `output_name`; returns what was locked. Nothing is compiled.

    `program` is a `discover_programs` handle, a `.smw` path under the programs folder or the
    unchanged `program` returned by `create_program_project`. To adopt an edit, keep the
    original program with its modules as `program`, repeat any `library_entries` and pass the
    edited file as `entrypoint_source`. Organized and bundled copies may lack those modules.
    Pass the returned `manifest` and `lock` paths unchanged as `project_manifest` and
    `project_lock` to the edit and build tools. A relative path is tried under the programs
    folder first, so it can open another job with the same folder name. The copy holds the
    program's own modules and, after `simplwin setup` on this server, the stock symbols and
    tables a build needs. Without setup, adoption needs `gates`
    ({"integrity":R,"provenance":R,"license":R}, R "passed" or "not-applicable") and the
    project cannot build; use a server whose build route is available.

    `library_entries` is needed only to insert a `catalog_library_search` part (a device
    with `draft_device_tree_edit`, a module with `insert-module`): each item is
    {"library_id","version","entry_id"} copied from a result, and `libraries` narrows
    where its dependencies resolve. `tables`
    (`SNAPSHOT_ID@VERSION`) and `runtime` replace what setup selected; pass them together.
    IR drivers resolve from the program's folder, then `ir_user_search_roots`,
    `ir_stock_archive` or `ir_stock_search_roots`, all under the installation folder.
    `entrypoint_source` is a `.smw` an earlier apply published, to chain edits. To deploy
    later, also pass `target_policy`,
    `rollback_lpz_path` (the `.lpz` the slot runs now) and any `truth_table_scenario` the
    policy needs.
    """

    from simplwin_catalog.shipped_catalogs import shipped_stock_symbol_catalogs
    from simplwin_project.setup import RECEIPT, selected_installation

    smw = _adoption_program(str(program))
    installed_selectors = tables is None and runtime is None
    receipt = ASSET_STORE_ROOT / RECEIPT
    catalog_paths = []
    if (installed_selectors or gates is None) and (receipt.exists() or receipt.is_symlink()):
        selected = selected_installation(ASSET_STORE_ROOT)
        if gates is None:
            gates = selected["gates"]
        if installed_selectors:
            tables, runtime = selected["tables"], selected["runtime"]
            if not catalogs:
                catalog_paths = [str(path) for path in shipped_stock_symbol_catalogs()]
    if gates is None:
        raise ValueError("Run simplwin setup or pass gates to adopt this program.")
    names = list(catalogs or [])
    if len(names) > 16:
        raise ValueError("at most 16 catalogs")
    for name in names:
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,95}", name):
            raise ValueError("catalogs must name corpus catalog directories")
        catalog_paths.append(str(_adopt_catalog(name)))
    payload: dict[str, Any] = {
        "program": str(smw),
        "output": str(_new_output(output_name)),
        "store": str(_adopted_store(must_exist=False)),
        "gates": gates,
        "catalogs": catalog_paths,
    }
    if target_profile is not None:
        payload["target_profile"] = target_profile
    if target_policy is not None:
        payload["target_policy"] = str(_target_policy(target_policy))
    if rollback_lpz_path is not None:
        payload["rollback"] = str(_project_file(rollback_lpz_path, suffixes=(".lpz",))[0])
    if truth_table_scenario is not None:
        payload["truth_table"] = str(_project_file(truth_table_scenario)[0])
    if library_entries is not None:
        payload.update(library_entries=library_entries, library_store=str(ASSET_STORE_ROOT), libraries=libraries)
    elif libraries is not None:
        raise ValueError("libraries requires exact library_entries")
    for key, selector in (("tables", tables), ("runtime", runtime)):
        if selector is not None:
            payload[key] = _bounded_discovery_text(selector, key, 512)
    if tables is not None:
        payload["library_store"] = str(ASSET_STORE_ROOT)
    if ir_stock_archive is not None:
        _bounded_discovery_text(ir_stock_archive, "ir_stock_archive", 1024)
        payload["ir_stock_archive"] = str(_safe_toolchain_path(ir_stock_archive))
    if original_source_path is not None:
        _bounded_discovery_text(original_source_path, "original_source_path", 2048)
        payload["original_source_path"] = original_source_path
    if smpwin_ini is not None:
        _bounded_discovery_text(smpwin_ini, "smpwin_ini", 1024)
        payload["smpwin_ini"] = str(_safe_toolchain_path(smpwin_ini))
    for key, directory in (("splus_user_root", splus_user_root), ("user_module_root", user_module_root)):
        if directory is not None:
            _bounded_discovery_text(directory, key, 1024)
            payload[key] = _safe_toolchain_roots([directory])[0]
    for key, roots in (("ir_user_roots", ir_user_search_roots), ("ir_stock_roots", ir_stock_search_roots)):
        if roots is not None:
            for root in roots:
                _bounded_discovery_text(root, "IR search root", 1024)
            payload[key] = _safe_toolchain_roots(roots)
    if project_id is not None:
        payload["project_id"] = project_id
    if entrypoint_source is not None:
        payload["entrypoint_source"] = str(
            _safe_output_file(entrypoint_source, suffixes=(".smw",))
        )
    return _controller_data("project.adopt", payload)


@mcp.tool(timeout=120)
def catalog_library_import(source: str, library_id: str | None = None, plan_only: bool = True) -> dict[str, Any]:
    """Import a user module library from a configured source or a folder, .zip, .tar.gz or .tgz beneath the library import root. Supply library_id for a path. The default plan reports indexed and skipped files without writing. Set plan_only=false to publish a version to a writable asset store. Unchanged inputs reuse their version. The owner configures Git sources and pins their commits. Use catalog_libraries to list versions and catalog_library_search to find modules."""
    return _controller_data("catalog.library.import", {"store": str(ASSET_STORE_ROOT), "source": source,
                                                      "library_id": library_id, "plan_only": plan_only})


if os.environ.get("SIMPLWIN_LIBRARY_IMPORT", "").strip().lower() == "off":
    _withdraw_tool("catalog_library_import")


@mcp.tool()
def catalog_libraries() -> dict[str, Any]:
    """List indexed database and approved module/IR library versions before opening a project."""
    return _controller_data("catalog.library.query", {"store": str(ASSET_STORE_ROOT), "action": "libraries"})


@mcp.tool()
def catalog_library_search(
    query: str = "", kinds: list[str] | None = None,
    libraries: list[dict[str, str]] | None = None, offset: int = 0, limit: int = 20,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Search symbols, modules, devices and IR without a project or donor program.

    Search covers every indexed version unless `libraries` selects exact library_id/version pairs. Results report
    byte availability, insertion and build requirements separately. Continue with
    next_offset and the first page's sha256 as expected_sha256.
    """
    return _controller_data("catalog.library.query", {
        "store": str(ASSET_STORE_ROOT), "action": "search", "query": query,
        "kinds": kinds or [], "libraries": libraries, "offset": offset,
        "limit": limit, "expected_sha256": expected_sha256,
    })


@mcp.tool()
def catalog_library_describe(
    library_id: str, version: str, entry_id: str, section: str = "summary",
    offset: int = 0, expected_sha256: str | None = None,
    shape: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Describe an exact catalog entry and page definitions, interfaces, dependencies or issues.

    Concatenate content_json before parsing, retaining sha256 on continuation.
    The construction section takes optional total inputs/outputs/parameters in
    shape and returns legal positions, types, layout, parameters and support.
    """
    return _controller_data("catalog.library.query", {
        "store": str(ASSET_STORE_ROOT), "action": "describe", "library_id": library_id,
        "version": version, "entry_id": entry_id, "section": section,
        "offset": offset, "expected_sha256": expected_sha256,
        "shape": shape,
    })


@mcp.tool()
def catalog_library_resolve(
    selections: list[dict[str, str]], libraries: list[dict[str, str]] | None = None,
    section: str = "summary", offset: int = 0, expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Resolve exact library_id/version/entry_id selections and their transitive bytes.

    Missing, encrypted or competing definitions return named findings. Select an
    exact competing entry or narrow libraries to settle version conflicts.
    Resolution does not insert source or run a compiler.
    """
    return _controller_data("catalog.library.query", {
        "store": str(ASSET_STORE_ROOT), "action": "resolve", "selections": selections,
        "libraries": libraries, "section": section, "offset": offset,
        "expected_sha256": expected_sha256,
    })


@mcp.tool()
def catalog_search(project_lock: str, query: str = "") -> list[dict[str, Any]]:
    """Search the locked user and Crestron module catalogs; returns every matching module with its full interface.

    For a large catalog, use `catalog_modules_page` and then `catalog_module_page` instead.
    """

    _, lock_path, store = _locked_project(None, project_lock)
    report = _controller_data(
        "catalog.module.query",
        {
            "action": "search",
            "store": str(store),
            "lock": str(lock_path),
            "query": query,
        },
    )
    return list(report["results"])


@mcp.tool()
def catalog_resolve_module(
    project_lock: str,
    module_name: str,
    version: str | None = None,
) -> dict[str, Any]:
    """Resolve a module from the locked catalog; returns its complete interface.

    For a large module, `catalog_module_page` pages the pin, parameter, issue, dependency
    and policy sections instead.
    """

    _, lock_path, store = _locked_project(None, project_lock)
    payload: dict[str, Any] = {
        "action": "resolve",
        "store": str(store),
        "lock": str(lock_path),
        "query": module_name,
    }
    if version is not None:
        payload["version"] = version
    return _controller_data("catalog.module.query", payload)


def _collection_cursor_state(
    cursor: str | None,
    *,
    resource: str,
    snapshot: str,
    query: str,
    section: str,
) -> tuple[int | str | None, identity.IdentityKey]:
    deployment = _discovery_identity()
    if cursor is None:
        return None, deployment.active
    state = deployment.open_collection_cursor(
        cursor,
        resource=resource,
        snapshot=snapshot,
        query=query,
        section=section,
        scope=_discovery_scope(),
    )
    return state.after, state.key


def _collection_cursor_minter(
    *,
    resource: str,
    snapshot: str,
    query: str,
    section: str,
    key: identity.IdentityKey,
):
    def mint(after: int | str) -> str:
        return _discovery_identity().mint_collection_cursor(
            after=after,
            resource=resource,
            snapshot=snapshot,
            query=query,
            section=section,
            scope=_discovery_scope(),
            key=key,
        )

    return mint


def _bounded_discovery_text(value: str, label: str, maximum: int) -> str:
    if not isinstance(value, str) or not value or any(c in value for c in "\x00\r\n"):
        raise ValueError(f"{label} must be bounded single-line text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{label} must be valid Unicode") from None
    if len(encoded) > maximum:
        raise ValueError(f"{label} exceeds its byte limit")
    return value


#: Controller refusals that name only the caller's own mistake, and what to send instead.
_DISCOVERY_CALLER_ERRORS = {
    "module_filename is required for module_instances": (
        "section=\"module_instances\" needs module_filename, the exact file name of a UMC module "
        "in this program, such as \"Room Control.umc\"; preflight_program_modules(section=\"instances\") "
        "on the project adopt_program_project made from this program lists each instance's module_name"
    ),
    "module_filename must name a UMC carrier": "module_filename must name a .umc module file",
    "symbol_handle is required for binding sections": (
        "sections inputs, outputs and parameters need symbol_handle; "
        "section=\"symbols\" lists each symbol's symbol_handle"
    ),
    "unknown symbol_handle": (
        "symbol_handle names no symbol in this program; section=\"symbols\" lists them"
    ),
}


def _bounded_discovery_call(call: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        return call()
    except (access.AccessDenied, identity.CursorRefused):
        raise
    except bounded_discovery.DiscoveryError:
        raise
    except Exception as exc:
        caller_error = _DISCOVERY_CALLER_ERRORS.get(getattr(exc, "reason", None))
        if caller_error is not None:
            raise ValueError(caller_error) from None
        match = re.search(
            r"item-too-large: section=[a-z_]+ index=[A-Za-z0-9._-]+", str(exc)
        )
        if match is not None:
            raise bounded_discovery.DiscoveryItemTooLarge(match.group(0)) from None
        raise ValueError("bounded discovery request could not be completed") from None


def _catalog_modules_page_impl(
    project_lock: str,
    query: str = "",
    limit: StrictInt = bounded_discovery.DEFAULT_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    _, lock_path, store = _locked_project(None, project_lock)
    collection = _controller_data(
        "catalog.module.query",
        {
            "action": "discovery-modules",
            "store": str(store),
            "lock": str(lock_path),
            "query": query,
        },
    )
    rows = list(collection["rows"])
    snapshot = str(collection["snapshot_sha256"])
    normalized_query = str(collection["query_binding"])
    resource = f"catalog-modules:{project_lock}"
    after, page_key = _collection_cursor_state(
        cursor,
        resource=resource,
        snapshot=snapshot,
        query=normalized_query,
        section="modules",
    )
    return bounded_discovery.page_collection(
        schema_version="simplwin.catalog-modules-page/v1",
        projection="catalog_modules",
        section="modules",
        query=normalized_query,
        snapshot_sha256=snapshot,
        rows=rows,
        limit=limit,
        after=after,
        mint_cursor=_collection_cursor_minter(
            resource=resource,
            snapshot=snapshot,
            query=normalized_query,
            section="modules",
            key=page_key,
        ),
    )


@mcp.tool()
def catalog_modules_page(
    project_lock: StrictStr,
    query: StrictStr = "",
    limit: StrictInt = bounded_discovery.DEFAULT_LIMIT,
    cursor: StrictStr | None = None,
) -> dict[str, Any]:
    """Page lightweight locked module identities without interface expansion.

    Matching is a case-insensitive substring over authoritative filename,
    asset id, and version only. Unlike catalog_search, editorial interface
    names are not searched. A hit is discovery, not resolution or
    compatibility proof; resolve its filename/version with catalog_module_page.
    """

    project_lock = _bounded_discovery_text(project_lock, "project_lock", 1_024)
    if query:
        query = _bounded_discovery_text(query, "query", 1_024)
    if cursor is not None:
        cursor = _bounded_discovery_text(cursor, "cursor", 4_096)
    return _bounded_discovery_call(
        lambda: _catalog_modules_page_impl(project_lock, query, limit, cursor)
    )


def _catalog_module_page_impl(
    project_lock: str,
    module_name: str,
    version: str | None = None,
    section: str = "summary",
    limit: StrictInt = bounded_discovery.DEFAULT_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    _, lock_path, store = _locked_project(None, project_lock)
    payload: dict[str, Any] = {
        "action": "discovery-module",
        "store": str(store),
        "lock": str(lock_path),
        "query": module_name,
        "section": section,
    }
    if version is not None:
        payload["version"] = version
    collection = _controller_data("catalog.module.query", payload)
    rows = list(collection["rows"])
    summary = dict(collection["summary"])
    snapshot = str(collection["snapshot_sha256"])
    normalized_name = str(collection["query_binding"])
    query_binding = json.dumps(
        [normalized_name, version], ensure_ascii=False, separators=(",", ":")
    )
    resource = f"catalog-module:{project_lock}"
    after, page_key = _collection_cursor_state(
        cursor,
        resource=resource,
        snapshot=snapshot,
        query=query_binding,
        section=section,
    )
    return bounded_discovery.page_collection(
        schema_version="simplwin.catalog-module-page/v1",
        projection="catalog_module",
        section=section,
        query=normalized_name,
        snapshot_sha256=snapshot,
        rows=rows,
        limit=limit,
        after=after,
        mint_cursor=_collection_cursor_minter(
            resource=resource,
            snapshot=snapshot,
            query=query_binding,
            section=section,
            key=page_key,
        ),
        extra={"summary": summary},
    )


@mcp.tool()
def catalog_module_page(
    project_lock: StrictStr,
    module_name: StrictStr,
    version: StrictStr | None = None,
    section: StrictStr = "summary",
    limit: StrictInt = bounded_discovery.DEFAULT_LIMIT,
    cursor: StrictStr | None = None,
) -> dict[str, Any]:
    """Resolve one locked module and page a whitelisted interface section.

    Sections are summary, input_pins, output_pins, parameters, issues,
    dependencies, and descriptor_policy. Parsed completeness and fixed-shape
    flags describe the scanner result; they do not prove runtime semantics.
    """

    project_lock = _bounded_discovery_text(project_lock, "project_lock", 1_024)
    module_name = _bounded_discovery_text(module_name, "module_name", 1_024)
    if version is not None:
        version = _bounded_discovery_text(version, "version", 128)
    section = _bounded_discovery_text(section, "section", 64)
    if cursor is not None:
        cursor = _bounded_discovery_text(cursor, "cursor", 4_096)
    return _bounded_discovery_call(
        lambda: _catalog_module_page_impl(
            project_lock, module_name, version, section, limit, cursor
        )
    )


@mcp.tool()
def module_upgrade_request_schema() -> dict[str, Any]:
    """Return the exact packaged module-upgrade request JSON Schema.

    This performs no planning or build. Semantic constraints and the source of
    each field are reported beside the unchanged packaged schema.
    """

    return _controller_data(
        "catalog.module.query",
        {"action": "upgrade-request-schema"},
    )


@mcp.tool()
def classify_module_change(
    before_asset_id: str,
    before_version: str,
    after_asset_id: str,
    after_version: str,
) -> dict[str, Any]:
    """Conservatively compare two exact central-catalog module versions.

    The result can prove exact or positional public binding, but deliberately
    never claims behavioral/runtime equivalence or authorizes promotion. No
    donor-program path is accepted or consulted.
    """

    return _controller_data(
        "module.change.classify",
        {
            "store": str(ASSET_STORE_ROOT),
            "before_asset_id": before_asset_id,
            "before_version": before_version,
            "after_asset_id": after_asset_id,
            "after_version": after_version,
        },
    )


def _module_upgrade_inputs(
    before_project_manifest: str,
    before_project_lock: str,
    after_project_manifest: str,
    after_project_lock: str,
) -> tuple[Path, Path, Path, Path]:
    return (
        _safe_path(before_project_manifest, suffixes=(".json",)),
        _safe_path(before_project_lock, suffixes=(".json",)),
        _safe_path(after_project_manifest, suffixes=(".json",)),
        _safe_path(after_project_lock, suffixes=(".json",)),
    )


@mcp.tool()
def module_upgrade_impact_page(
    before_project_manifest: SkipValidation[str],
    before_project_lock: SkipValidation[str],
    after_project_manifest: SkipValidation[str],
    after_project_lock: SkipValidation[str],
    upgrade_request: SkipValidation[dict[str, Any]],
    symbol_handle: SkipValidation[int],
    section: SkipValidation[str] = "summary",
    limit: SkipValidation[int] = bounded_discovery.DEFAULT_LIMIT,
    cursor: SkipValidation[str | None] = None,
) -> dict[str, Any]:
    """Show how a module upgrade changes one instance's pins and parameters, in pages of at most 8 KiB. Builds and changes nothing.

    Pass the `upgrade_request` (see `module_upgrade_request_schema`), the before and after
    project files and the instance's `symbol_handle`. Sections are summary, inputs, outputs
    and parameters; only fixed plaintext UMC modules are supported. This is static evidence,
    not proof of compatibility.
    """
    try:
        from simplwin_authoring import ModuleUpgradeRequest

        bounded_discovery.validate_limit(limit)
        if not isinstance(section, str) or section not in {
            "summary",
            "inputs",
            "outputs",
            "parameters",
        }:
            raise ValueError("invalid impact section")
        if cursor is not None:
            _bounded_discovery_text(cursor, "cursor", 8_192)
        if (
            not isinstance(upgrade_request, dict)
            or bounded_discovery.canonical_size(upgrade_request) > 131_072
        ):
            raise ValueError("invalid impact request")
        request = ModuleUpgradeRequest.from_dict(upgrade_request)
        references = (
            before_project_manifest,
            before_project_lock,
            after_project_manifest,
            after_project_lock,
        )
        for value in references:
            _bounded_discovery_text(value, "document", 1_024)
        before_manifest, before_lock, after_manifest, after_lock = (
            _module_upgrade_inputs(*references)
        )
        source = before_manifest.parent / request.entrypoint
        _safe_path(source.relative_to(PROGRAMS_ROOT).as_posix(), suffixes=(".smw",))
        collection = _controller_data(
            "module.upgrade.impact",
            {
                "before_manifest": str(before_manifest),
                "before_lock": str(before_lock),
                "after_manifest": str(after_manifest),
                "after_lock": str(after_lock),
                "project_root": str(before_manifest.parent),
                "store": str(ASSET_STORE_ROOT),
                "request": upgrade_request,
                "symbol_handle": symbol_handle,
                "section": section,
            },
            redact_owner_paths=True,
        )
        snapshot = collection["snapshot_sha256"]
        query = request.sha256
        resource = f"module-upgrade-impact:{symbol_handle}"
        after, key = _collection_cursor_state(
            cursor, resource=resource, snapshot=snapshot, query=query, section=section
        )
        return bounded_discovery.page_collection(
            schema_version="simplwin.module-upgrade-impact-page/v1",
            projection="module_upgrade_impact",
            section=section,
            query=query,
            snapshot_sha256=snapshot,
            rows=collection["rows"],
            limit=limit,
            after=after,
            mint_cursor=_collection_cursor_minter(
                resource=resource,
                snapshot=snapshot,
                query=query,
                section=section,
                key=key,
            ),
            extra={"summary": collection["summary"]},
        )
    except (access.AccessDenied, identity.CursorRefused):
        raise
    except Exception:
        raise ToolError("module-upgrade-impact-invalid") from None


@mcp.tool()
def plan_module_upgrade(
    before_project_manifest: str,
    before_project_lock: str,
    after_project_manifest: str,
    after_project_lock: str,
    upgrade_request: dict[str, Any],
) -> dict[str, Any]:
    """Build a module-upgrade candidate without changing the source and report it.

    Both projects and the module change must already be locked and available here. A change
    that is not eligible is refused by reason code before any build.
    """

    before_manifest, before_lock, after_manifest, after_lock = _module_upgrade_inputs(
        before_project_manifest,
        before_project_lock,
        after_project_manifest,
        after_project_lock,
    )
    return _controller_data(
        "module.upgrade.candidate",
        {
            "action": "plan",
            "before_manifest": str(before_manifest),
            "before_lock": str(before_lock),
            "after_manifest": str(after_manifest),
            "after_lock": str(after_lock),
            "project_root": str(before_manifest.parent),
            "store": str(ASSET_STORE_ROOT),
            "request": upgrade_request,
        },
        allow_failure_report=True,
    )


@mcp.tool()
def bundle_module_upgrade(
    before_project_manifest: str,
    before_project_lock: str,
    after_project_manifest: str,
    after_project_lock: str,
    upgrade_request: dict[str, Any],
    output_name: str,
    authorize_write: StrictBool = False,
) -> dict[str, Any]:
    """Atomically publish one review-only module-upgrade candidate bundle.

    Publication requires explicit authorization and a new output directory.
    It never replaces source, promotes an asset channel, or claims behavioral
    or runtime equivalence.
    """

    if authorize_write is not True:
        raise ValueError("bundle_module_upgrade requires authorize_write=true")
    before_manifest, before_lock, after_manifest, after_lock = _module_upgrade_inputs(
        before_project_manifest,
        before_project_lock,
        after_project_manifest,
        after_project_lock,
    )
    output = _new_output(output_name)
    return _edit_result("bundle_module_upgrade", _controller_data(
        "module.upgrade.candidate",
        {
            "action": "bundle",
            "authorize_write": True,
            "before_manifest": str(before_manifest),
            "before_lock": str(before_lock),
            "after_manifest": str(after_manifest),
            "after_lock": str(after_lock),
            "project_root": str(before_manifest.parent),
            "store": str(ASSET_STORE_ROOT),
            "request": upgrade_request,
            "output": str(output),
        },
        allow_failure_report=True,
    ))


@mcp.tool()
def catalog_search_stock_symbol(
    project_lock: str, query: str = ""
) -> list[dict[str, Any]]:
    """Search the project's locked stock-symbol catalogs; returns the matching entries.

    A symbol listed here is not necessarily one an edit can insert; the edit tools refuse
    the ones they cannot.
    """

    _, lock_path, store = _locked_project(None, project_lock)
    report = _controller_data(
        "catalog.stock_symbol.query",
        {
            "action": "search",
            "store": str(store),
            "lock": str(lock_path),
            "query": query,
        },
    )
    return list(report["results"])


@mcp.tool()
def catalog_resolve_stock_symbol(project_lock: str, query: str) -> dict[str, Any]:
    """Resolve one stock symbol in the project's locked catalogs; returns its pins with their cue names, and its parameters.

    `project_lock` comes from `create_program_project` or `adopt_program_project`. `query` is
    a canonical name (`or-2`) or a decimal code. A display name such as "OR" is refused as
    ambiguous when several symbols share it; `catalog_search_stock_symbol` lists each one's
    `canonical_name`.
    """

    _, lock_path, store = _locked_project(None, project_lock)
    return _controller_data(
        "catalog.stock_symbol.query",
        {
            "action": "resolve",
            "store": str(store),
            "lock": str(lock_path),
            "query": query,
        },
    )


@mcp.tool()
def catalog_lookup_device_model(
    models: list[str], generation: str | None = None
) -> dict[str, Any]:
    """Look up Crestron device model numbers in an indexed Crestron Database generation.

    Returns, per model, present or absent with SmC, device code, pin shape and
    the generation the answer came from. A model missing from the generation is
    reported as absent from that generation, never as unknown. The index may be
    a candidate generation; the answer names which one and whether it is promoted.
    """

    return _controller_data(
        "catalog.device.lookup",
        {
            "store": str(ASSET_STORE_ROOT),
            "models": list(models),
            "generation": generation,
        },
    )


@mcp.tool()
def plan_program_edit(
    project_manifest: str,
    project_lock: str,
    edit_plan: dict[str, Any],
) -> dict[str, Any]:
    """Check a hand-written `simplwin.program-edit` plan, including a native build, and publish nothing; returns the validation report.

    Prefer `draft_program_edit_intent`. Versions: v1 inserts modules; v2 and v3 insert stock
    symbols; v4 removes one; v5 rebinds a stock pin; v6 chains 2 to 32 of those; v10 changes
    a duration; v11 changes a stock symbol's class to one with the same pins, such as AND to
    OR. v7, v8, v9 and v12 are refused by name. Publish with `apply_program_edit` or
    `bundle_program_edit`.
    """

    manifest, lock, store = _locked_project(project_manifest, project_lock)
    return _controller_data(
        "program.edit.structured",
        {
            "action": "plan",
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "edit_plan": edit_plan,
        },
    )


@mcp.tool()
def apply_program_edit(
    project_manifest: str,
    project_lock: str,
    edit_plan: dict[str, Any],
    output_name: str,
    authorize_write: StrictBool = False,
) -> dict[str, Any]:
    """Check a `simplwin.program-edit` plan, including a native build, and publish the edited program as the new `.smw` file `output_name`; returns the report.

    Pass `authorize_write=true`. Neither the source program nor an existing output is
    replaced; `bundle_program_edit` also keeps the built artifacts.
    """

    if authorize_write is not True:
        raise ValueError("apply_program_edit requires authorize_write=true")
    manifest, lock, store = _locked_project(project_manifest, project_lock)
    output = _new_output_source(output_name)
    return _edit_result("apply_program_edit", _controller_data(
        "program.edit.structured",
        {
            "action": "apply",
            "authorize_write": True,
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "edit_plan": edit_plan,
            "output": str(output),
        },
    ))


_BUNDLE_STORE_FILE = ".simplwin-store"
_BUNDLE_TOOLS = {"program.edit.structured": "bundle_program_edit", "program.edit.intent": "bundle_program_edit_intent"}


def _publish_edit_bundle(capability: str, payload: dict[str, Any], store: Path, output: Path) -> dict[str, Any]:
    from simplwin_fsio import create_exclusive, publish_new, sync_dir

    # Keep the store origin and the bundle in one publication, including when two callers race.
    with tempfile.TemporaryDirectory(prefix=".bundle-", dir=output.parent) as staging:
        bundle = Path(staging) / output.name
        result = _controller_data(capability, {**payload, "store": str(store), "output": str(bundle)})
        origin = b"release" if store == ASSET_STORE_ROOT else b"adopted"
        create_exclusive(bundle / _BUNDLE_STORE_FILE, origin)
        sync_dir(bundle)
        publish_new(bundle, output)
        sync_dir(output.parent)
    return _edit_result(_BUNDLE_TOOLS[capability], result)


@mcp.tool()
def bundle_program_edit(
    project_manifest: str,
    project_lock: str,
    edit_plan: dict[str, Any],
    output_name: str,
    authorize_write: StrictBool = False,
) -> dict[str, Any]:
    """Apply a `simplwin.program-edit` plan, build once and publish a bundle in the new directory `output_name`; returns the edit report.

    The bundle holds the manifest, lock, edited source and built artifacts; pass its
    `output_name` as `candidate_root` to `compile_native_candidate` or
    `transaction_run_candidate`. Pass `authorize_write=true`. An existing output is never
    replaced.
    """

    if authorize_write is not True:
        raise ValueError("bundle_program_edit requires authorize_write=true")
    manifest, lock, store = _locked_project(project_manifest, project_lock)
    output = _new_output(output_name)
    return _publish_edit_bundle(
        "program.edit.structured",
        {
            "action": "bundle",
            "authorize_write": True,
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "edit_plan": edit_plan,
        },
        store, output,
    )


def _device_tree_payload(
    action: str,
    project_manifest: str,
    project_lock: str,
    donor_programs: list[str] | None,
) -> dict[str, Any]:
    manifest, lock, store = _locked_project(project_manifest, project_lock)
    donors = list(donor_programs or [])
    if len(donors) > 16:
        raise ValueError("at most 16 donor_programs")
    return {
        "action": action,
        "manifest": str(manifest),
        "lock": str(lock),
        "project_root": str(manifest.parent),
        "store": str(store),
        "donor_programs": [str(_resolve_reference(item, suffixes=(".smw",))[0]) for item in donors],
    }


from mcp_server.report_cache import ReportCache  # noqa: E402

_authoring_reports = ReportCache()


def _authoring_report(
    family: str, capability: str, payload: dict[str, Any], *,
    section: str = "summary", offset: int = 0, length: int = 4096,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    from mcp_server.report_cache import input_stamp, request_key
    from mcp_server.report_pages import prepare_report

    key = request_key(str(_output_root()), family, payload)
    stamp = input_stamp(payload)
    prepared = None
    if payload["action"] == "plan" and section != "summary":
        prepared = _authoring_reports.get(key, stamp, expected_sha256)
    if prepared is None:
        report = _controller_data(capability, payload, redact_owner_paths=True)
        prepared = prepare_report(report, family=family)
        if stamp == input_stamp(payload):
            _authoring_reports.put(key, stamp, prepared)
    answer = prepared.response(
        section=section, offset=offset, length=length, expected_sha256=expected_sha256,
    )
    if payload["action"] == "apply" and "details" in answer:
        retained = _terminal_result(
            "apply_device_tree_edit" if family == "device-tree" else "apply_room_template",
            report, limit=sys.maxsize, next_action=(
                _build_next(report) + " explain_call(call_id) reads the complete report."
                if report.get("success") is True else ""
            ),
        )
        answer.update({name: retained[name] for name in ("terminal", "receipt") if name in retained})
    return answer


@mcp.tool()
def draft_device_tree_edit(
    project_manifest: str,
    project_lock: str,
    operations: list[dict[str, Any]],
    donor_programs: list[str] | None = None,
) -> dict[str, Any]:
    """Wrap device-tree `operations` in a complete `simplwin.program-edit` plan pinned to this project and its donors; returns the plan and writes nothing.

    Pass it unchanged as `edit_plan` to `plan_device_tree_edit` or `apply_device_tree_edit`.
    Operations: `import-subtrees` (a donor named {"label": "<donor .smw file name>"} and
    listed in `donor_programs`), `set-ethernet-ip-id`, `set-ethernet-address`,
    `remove-subtrees`, `edit-pins`, `insert-stock-symbol`, `edit-device-parameter`,
    `set-labels`, `insert-library-component` and `insert-device`. To insert a TCP/IP Client,
    set `address` to the remote device's IP address or hostname. A null `address` saves the
    device's database default, or 127.0.0.1 if there is none.
    """

    payload = _device_tree_payload("draft", project_manifest, project_lock, donor_programs)
    payload["operations"] = operations
    return _controller_data("program.edit.device_tree", payload, redact_owner_paths=True)


@mcp.tool()
def plan_device_tree_edit(
    project_manifest: str,
    project_lock: str,
    edit_plan: dict[str, Any],
    donor_programs: list[str] | None = None,
    report_section: SkipValidation[str] = "summary",
    report_offset: SkipValidation[int] = 0,
    report_length: SkipValidation[int] = 4096,
    expected_report_sha256: SkipValidation[str | None] = None,
) -> dict[str, Any]:
    """Check a device-tree edit plan and write nothing; returns a summary with device handles, validation, lint and the build result.

    `edit_plan` is the `draft_device_tree_edit` document; list its donors in
    `donor_programs`. With tables in the lock, an edit that fails a native build is refused
    unless the unedited program fails too. A report over 8 KiB is summarized: page it with `report_section`
    ("report" or a name from `details.sections`), `report_offset` set to `next_offset` and
    `expected_report_sha256`, then join the `content_json` pages.
    """

    from mcp_server.report_pages import validate_query

    validate_query(report_section, report_offset, report_length, expected_report_sha256)
    payload = _device_tree_payload("plan", project_manifest, project_lock, donor_programs)
    payload["edit_plan"] = edit_plan
    return _authoring_report(
        "device-tree", "program.edit.device_tree", payload,
        section=report_section, offset=report_offset, length=report_length,
        expected_sha256=expected_report_sha256,
    )


@mcp.tool()
def apply_device_tree_edit(
    project_manifest: str,
    project_lock: str,
    edit_plan: dict[str, Any],
    output_name: str,
    donor_programs: list[str] | None = None,
    authorize_write: StrictBool = False,
) -> dict[str, Any]:
    """Run the `plan_device_tree_edit` checks on a device-tree edit plan and publish the edited program as the new `.smw` file `output_name`; returns the report.

    Pass `authorize_write=true`. An existing file is never replaced and the project stays
    unchanged. To build the result, adopt the original program again with `entrypoint_source`
    naming this file, then pass the manifest and lock that adoption returns to
    `compile_native_project`. Read the rest of a large report with
    `plan_device_tree_edit` and the same plan and donors.
    """

    if authorize_write is not True:
        raise ValueError("apply_device_tree_edit requires authorize_write=true")
    payload = _device_tree_payload("apply", project_manifest, project_lock, donor_programs)
    payload.update(
        {
            "edit_plan": edit_plan,
            "output": str(_new_output_source(output_name)),
            "authorize_write": True,
        }
    )
    return _authoring_report("device-tree", "program.edit.device_tree", payload)


@mcp.tool()
def plan_room_template(
    project_manifest: str,
    project_lock: str,
    room_map: dict[str, Any],
    donor_programs: list[str] | None = None,
    report_section: SkipValidation[str] = "summary",
    report_offset: SkipValidation[int] = 0,
    report_length: SkipValidation[int] = 4096,
    expected_report_sha256: SkipValidation[str | None] = None,
) -> dict[str, Any]:
    """Stamp a room template several times from a `simplwin.room-template-map/v1` map and write nothing; returns what each copy creates.

    The map names the template (subtrees and Ethernet devices of this program or of one donor
    in `donor_programs`) and, per copy, the room name, renames, device IP-IDs, names and
    addresses, and module parameter values. Cresnet and IR ports, EISC offsets and
    collisions are refused. A report over 8 KiB is summarized; page it with
    `report_section`, `next_offset` and `expected_report_sha256`.
    """

    from mcp_server.report_pages import validate_query

    validate_query(report_section, report_offset, report_length, expected_report_sha256)
    payload = _device_tree_payload("plan", project_manifest, project_lock, donor_programs)
    payload["room_map"] = room_map
    return _authoring_report(
        "room-template", "program.edit.room_template", payload,
        section=report_section, offset=report_offset, length=report_length,
        expected_sha256=expected_report_sha256,
    )


@mcp.tool()
def apply_room_template(
    project_manifest: str,
    project_lock: str,
    room_map: dict[str, Any],
    output_name: str,
    donor_programs: list[str] | None = None,
    authorize_write: StrictBool = False,
) -> dict[str, Any]:
    """Run the `plan_room_template` checks and publish the expanded program as the new `.smw` file `output_name`; returns the report.

    Pass `authorize_write=true`; nothing existing is replaced. To build the result, adopt the
    program again with `entrypoint_source` naming this file, then `compile_native_project`.
    """

    if authorize_write is not True:
        raise ValueError("apply_room_template requires authorize_write=true")
    payload = _device_tree_payload("apply", project_manifest, project_lock, donor_programs)
    payload.update(
        {
            "room_map": room_map,
            "output": str(_new_output_source(output_name)),
            "authorize_write": True,
        }
    )
    return _authoring_report("room-template", "program.edit.room_template", payload)


@mcp.tool()
def plan_timer_profile(
    project_manifest: str,
    project_lock: str,
    profile: dict[str, Any],
    mode: str,
) -> dict[str, Any]:
    """Turn a `simplwin.timer-profile/v1` profile into the edit plan that shortens its delays, writing nothing; returns the plan.

    The profile names duration parameters with their production literals and one integer
    `scale_divisor`. `mode="test"` returns the plan; `mode="off"` checks every delay still
    holds its production literal. Publish with `apply_timer_profile`.
    """

    manifest, lock, store = _locked_project(project_manifest, project_lock)
    return _controller_data(
        "program.edit.timer_profile",
        {
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "profile": profile,
            "mode": mode,
        },
    )


@mcp.tool()
def apply_timer_profile(
    project_manifest: str,
    project_lock: str,
    profile: dict[str, Any],
    mode: str,
    output_name: str,
    authorize_write: StrictBool = False,
) -> dict[str, Any]:
    """Publish a timer-profile project in the new directory `output_name`; returns the publish report.

    `mode="test"` publishes the shortened test build, whose builds deploy only to a `lab`
    target; `mode="off"` publishes the production manifest, lock and source unchanged. Pass
    `authorize_write=true`; nothing existing is replaced.
    """

    if authorize_write is not True:
        raise ValueError("apply_timer_profile requires authorize_write=true")
    manifest, lock, store = _locked_project(project_manifest, project_lock)
    output = _new_output(output_name)
    return _edit_result("apply_timer_profile", _controller_data(
        "program.edit.timer_profile",
        {
            "action": "apply",
            "authorize_write": True,
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "profile": profile,
            "mode": mode,
            "output": str(output),
        },
    ))


@mcp.tool()
def draft_program_edit_intent(
    project_manifest: str,
    project_lock: str,
    operations: list[dict[str, Any]],
) -> dict[str, Any]:
    """Wrap `operations` in a complete edit intent pinned to this project's lock and source; returns the intent and writes nothing.

    Pass the result unchanged as `intent` to `plan_program_edit_intent`,
    `apply_program_edit_intent` or `bundle_program_edit_intent`. `operations` is 1 to 32
    steps applied in order, each with `op`, `step_id` and `operation_id` (lowercase letters,
    digits and `._/-`). Handles come from `program_inspection_page` for a program under the
    programs folder, or `organize_program` and the `.smw` text (`H=`) for a project in your
    outputs. `query` is a stock symbol's canonical name (`or-2`) or code;
    `catalog_resolve_stock_symbol` gives its cue names (`I1`, `O1`) and pin numbers.

    A symbol is {"ref":"original","handle":N} or {"ref":"created","step_id":S}. A signal is
    {"ref":"original","handle":N} or {"ref":"created","step_id":S,"signal_id":G}; a cue may
    also take {"ref":"local","signal_id":G}, a signal this step declares.

    - insert-stock-symbol: query, parent (a logic folder), comment ("" with the native
      provider), signals, input_cues and output_cues (cue name to signal). A signal entry is {"signal_id":G,"mode":"create",
      "handle":null,"name":TEXT,"signal_type":T} or {"signal_id":G,"mode":"existing",
      "handle":N,"name":null,"signal_type":null}; T is digital, analog or serial.
    - rebind-stock-pin: query, target, direction ("input"/"output"), pin, replacement (a
      signal or {"ref":"new","signal_id":G,"name":TEXT,"signal_type":T}), delete_old_signal.
    - remove-stock-symbol: query, target, delete_signals (a list of signals).
    - insert-module: the insert-stock-symbol keys plus version and parameters (name to
      text); query is the module name `catalog_resolve_module` takes.
    - insert-stock-symbol-policy: the insert-stock-symbol keys plus dummy_cues and parameters.
    - provider="ide" only: rebind-pin (target, symbol_name, direction, pin, replacement) and
      edit-device-parameter (target, symbol_name, query, parameter, cue,
      domain "constant-literal", current_literal, new_literal).
    """

    manifest, lock, store = _locked_project(project_manifest, project_lock)
    return _controller_data(
        "program.edit.intent",
        {
            "action": "draft",
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "operations": operations,
        },
    )


@mcp.tool()
def plan_program_edit_intent(
    project_manifest: str,
    project_lock: str,
    intent: dict[str, Any],
    provider: str = "native",
) -> dict[str, Any]:
    """Check an edit intent and publish nothing; returns `success` and the result of each step.

    Pass the `draft_program_edit_intent` document as `intent`. The default
    `provider="native"` checks with a native build; `provider="ide"` checks source for SIMPL
    Windows to compile, also takes timer and analog stock symbols, `rebind-pin` and
    `edit-device-parameter`, and refuses a second driver on a signal. Planning is optional:
    apply and bundle run the same checks.
    """

    manifest, lock, store = _locked_project(project_manifest, project_lock)
    return _controller_data(
        "program.edit.intent",
        {
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "intent": intent,
            "provider": provider,
        },
    )


@mcp.tool()
def apply_program_edit_intent(
    project_manifest: str,
    project_lock: str,
    intent: dict[str, Any],
    output_name: str,
    authorize_write: StrictBool = False,
    provider: str = "native",
) -> dict[str, Any]:
    """Apply an edit intent and publish the edited program as the new file `output_name`, which must end in `.smw`; returns the edit report.

    Pass `authorize_write=true` and, as `intent`, the document `draft_program_edit_intent`
    returned. A native build checks the edit but its artifacts are not kept;
    `bundle_program_edit_intent` publishes them. To build this file later, adopt the original
    program again with `entrypoint_source` naming it, then pass the manifest and lock that
    adoption returns to `compile_native_project`. `provider="ide"` skips the native build and
    leaves compiling to SIMPL Windows. Neither the source program nor an existing output is
    replaced.
    """

    if authorize_write is not True:
        raise ValueError("apply_program_edit_intent requires authorize_write=true")
    manifest, lock, store = _locked_project(project_manifest, project_lock)
    output = _new_output_source(output_name)
    return _edit_result("apply_program_edit_intent", _controller_data(
        "program.edit.intent",
        {
            "action": "apply",
            "authorize_write": True,
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "intent": intent,
            "output": str(output),
            "provider": provider,
        },
    ))


@mcp.tool()
def bundle_program_edit_intent(
    project_manifest: str,
    project_lock: str,
    intent: dict[str, Any],
    output_name: str,
    authorize_write: StrictBool = False,
) -> dict[str, Any]:
    """Apply an edit intent, build once and publish a bundle in the new directory `output_name`; returns the edit report.

    In the bundle, `artifacts/` holds the built files, where `NAME.sm2` is the source before
    the edit; the edited source is at the report's `bundle.source_path` (`Program/NAME.smw`
    for an adopted project). `read_output_artifact` takes `<output_name>/artifacts/NAME.sig`.
    `output_name` is the `candidate_root` of `compile_native_candidate` and
    `transaction_run_candidate`. Pass `authorize_write=true` and the
    `draft_program_edit_intent` document as `intent`. Nothing existing is replaced.
    """

    if authorize_write is not True:
        raise ValueError("bundle_program_edit_intent requires authorize_write=true")
    manifest, lock, store = _locked_project(project_manifest, project_lock)
    output = _new_output(output_name)
    return _publish_edit_bundle(
        "program.edit.intent",
        {
            "action": "bundle",
            "authorize_write": True,
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "intent": intent,
        },
        store, output,
    )


@mcp.tool()
def compile_native_project(
    project_manifest: str,
    project_lock: str,
    output_name: str,
    offline: bool = False,
    allow_integrity_errors: bool = False,
) -> dict[str, Any]:
    """Build a locked project with the native compiler into the new directory `output_name`; returns `terminal`, `output_dir` and `artifacts`.

    The project is under the programs folder or is one `create_program_project` or
    `adopt_program_project` published. `offline=true` refuses inputs that exist only on this
    server, as the inputs of those projects do. Pass the exact manifest and lock paths
    returned for the current revision. An applied `.smw` is built only after
    `adopt_program_project` takes it as `entrypoint_source`. On a refusal,
    `terminal.reason_code` and `terminal.next` say what to change.
    """

    with _build_inputs():
        manifest, lock, store = _locked_project(project_manifest, project_lock)
        output = _new_output(output_name)
    return _native_build(
        "compile_native_project",
        {
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "output": str(output),
            "work_root": _scratch_root(),
            "offline": offline,
            **({"allow_integrity_errors": True} if allow_integrity_errors else {}),
        },
        integrity_remedy="call again with allow_integrity_errors=true",
    )


#: A build answer keeps these whole; the rest is previewed and explain_call reads all of it.
_BUILD_KEEP = ("output_dir", "artifacts", "project", "remaining_gates")
_BUILD_LIMIT = 4_096
_BUILD_CODE = re.compile(r"([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+): ")
_INTEGRITY_FINDING = re.compile(r"integrity\.[a-z_]+ \(IDE severity (\d)\)")
_CLI_INTEGRITY_REMEDY = " To build with this finding, use --allow-integrity-errors."


@contextmanager
def _build_inputs():
    try:
        yield
    except (access.AccessDenied, ToolError):
        raise
    except (OSError, ValueError) as cause:
        raise _refusal(f"build-inputs-invalid: {cause}", cause) from None


def _build_refusal(reason: str, result_kind: str, *, offline: bool, integrity_remedy: str) -> tuple[dict[str, Any], str]:
    """The compiler's refusal as a report, with the call that gets past it."""

    message, next_action = reason, ""
    integrity = _INTEGRITY_FINDING.match(reason)
    code = _BUILD_CODE.match(reason)
    if result_kind != "invalid_input":
        reason_code, stage = "run-ended-without-report", "execution"
    elif integrity:
        reason_code, stage = "BUILD-INTEGRITY-FINDING", "integrity"
        next_action = (
            f"To build with this finding, {integrity_remedy}." if integrity.group(1) == "3"
            else "Correct the program in SIMPL Windows; this finding cannot be waived."
        )
        message = reason.replace(_CLI_INTEGRITY_REMEDY, " " + next_action)
    elif offline and "cannot satisfy offline build" in reason:
        reason_code, stage = "BUILD-OFFLINE-INPUT", "inputs"
        next_action = "Call again with offline=false to build with this server's inputs."
    elif code:
        reason_code, stage = code.group(1), "inputs"
    else:
        reason_code, stage = "BUILD-REFUSED", "compile"
    report = {
        "success": False, "operation": "program.compile.native",
        "reason_code": reason_code, "stage": stage, "message": message,
    }
    return report, next_action


def _native_build(tool: str, payload: dict[str, Any], *, integrity_remedy: str) -> dict[str, Any]:
    outcome = controller.execute("program.compile.native", payload)
    if outcome.success:
        report, next_action = dict(outcome.data), "Use output_dir and artifacts. explain_call reads the complete report."
    else:
        report, next_action = _build_refusal(
            outcome.reason, outcome.result_kind, offline=payload["offline"] is True,
            integrity_remedy=integrity_remedy,
        )
    return _terminal_result(tool, report, limit=_BUILD_LIMIT, next_action=next_action, keep=_BUILD_KEEP)


@mcp.tool()
def organize_program(
    project_manifest: str,
    project_lock: str,
    layout: dict[str, Any] | None = None,
    parent_handle: StrictInt | None = None,
    offset: StrictInt = 0,
    output_name: str | None = None,
    plan_sha256: str | None = None,
    authorize_write: StrictBool = False,
) -> dict[str, Any]:
    """List Logic or preview folders, labels and explicit spare_signals. See simpl://programming-standards.

    Omit layout to browse a parent_handle. To save the preview as a new locked project,
    repeat the layout with its plan_sha256, a new output_name and authorize_write=true.
    Only the source, manifest and lock are published. Rebuild before use. IDE numbers can change.
    """
    from simplwin_authoring import organize

    write = output_name is not None or plan_sha256 is not None or authorize_write is not False
    if write and (authorize_write is not True or not output_name or not plan_sha256 or layout is None):
        raise ValueError("saving requires layout, output_name, plan_sha256 and authorize_write=true")
    manifest = _safe_output_file(project_manifest, suffixes=(".json",), create_namespace=False)
    lock = _safe_output_file(project_lock, suffixes=(".json",), create_namespace=False)
    if manifest.parent != lock.parent:
        raise ValueError("use a manifest and lock from the same adopted project")
    return organize.organize_program(
        manifest, lock, _adopted_store(), layout, parent_handle=parent_handle, offset=offset,
        output=_new_output(output_name) if write else None, plan_sha256=plan_sha256,
    )


@mcp.tool()
def create_program_archive(
    project_manifest: str,
    project_lock: str,
    output_name: str,
    authorize_write: StrictBool = False,
    build_result_path: str | None = None,
    allow_integrity_errors: StrictBool = False,
) -> dict[str, Any]:
    """Write an editable SIMPL Windows ZIP and a separate .smw.ASV recovery copy of a locked program.

    Pass the manifest and lock from `create_program_project` or `adopt_program_project`, a new
    `output_name` and `authorize_write=true`. By default the ZIP includes any build files
    captured at adoption. To use a current build, pass `build_result_path="<build output>/compile-result.json"`
    from `compile_native_project`. Only use `allow_integrity_errors=true` after reviewing IDE
    severity-3 findings. This tool does not compile. It returns `archive`, `autosave`,
    `sha256`, `autosave_sha256`, `entrypoint` and the list of archive `members`.
    """

    if authorize_write is not True:
        raise ValueError("create_program_archive requires authorize_write=true")
    from simplwin_authoring import ide_save

    manifest, lock, store = _locked_project(project_manifest, project_lock)
    build_result = None if build_result_path is None else _safe_output_file(build_result_path, suffixes=(".json",))
    output = _new_output(output_name)
    try:
        return ide_save.create_program_archive(manifest, lock, store, output, build_result=build_result,
                                               allow_integrity_errors=allow_integrity_errors)
    except ValueError as exc:
        if str(exc).endswith(_CLI_INTEGRITY_REMEDY):
            raise ValueError(str(exc).removesuffix(_CLI_INTEGRITY_REMEDY)
                             + " Review this finding before retrying with allow_integrity_errors=true.") from None
        raise


def _has_candidate_inputs(root: Path, lock: ProjectLock) -> bool:
    from simplwin_assets import AssetNotFoundError, AssetStore, canonical_json

    if not (root / "registry.sqlite3").is_file():
        return False
    store = AssetStore(root, read_only=True)
    try:
        for pin in lock.snapshots:
            snapshot = store.get_snapshot(pin.snapshot_id, pin.version)
            if hashlib.sha256(canonical_json(snapshot.to_dict())).hexdigest() != pin.sha256:
                return False
        return all(
            store.get_asset(ref.asset_id, ref.version).sha256 == ref.sha256
            for ref in lock.overrides.values()
        )
    except AssetNotFoundError:
        return False


def _candidate_store(lock_path: Path) -> Path:
    from simpl_compiler.confined_input import read_confined_regular_file
    from simplwin_project import ProjectLock

    marker = lock_path.parent / _BUNDLE_STORE_FILE
    try:
        marker.lstat()
    except FileNotFoundError:
        pass
    else:
        record = read_confined_regular_file(lock_path.parent, marker.name, maximum=7)
        if record is not None and record.payload == b"release":
            return ASSET_STORE_ROOT
        if record is not None and record.payload == b"adopted":
            return _adopted_store()
        raise ValueError("candidate store origin must be a regular file naming release or adopted")

    # Older and CLI bundles identify their inputs by content, without a store origin.
    lock = ProjectLock.load(lock_path)
    if _has_candidate_inputs(ASSET_STORE_ROOT, lock):
        return ASSET_STORE_ROOT
    adopted = _adopted_store(must_exist=False)
    if _has_candidate_inputs(adopted, lock):
        return adopted
    raise ValueError(
        "neither the release store nor this namespace's adopted-project store "
        "contains the candidate's locked snapshots and overrides at their pinned digests"
    )


@mcp.tool()
def compile_native_candidate(
    candidate_root: str,
    output_name: str,
    offline: bool = False,
) -> dict[str, Any]:
    """Rebuild an edit bundle into the new directory `output_name`; returns `terminal`, `output_dir` and `artifacts`.

    `candidate_root` is the bundle's `output_name` from `bundle_program_edit_intent` or
    `bundle_program_edit`. `offline=true` refuses an adopted project's bundle. The LPZ can
    differ from the bundle's own by its compile time stamp. Nothing existing is replaced.
    """

    with _build_inputs():
        root = _existing_output_dir(candidate_root)
        manifest = _safe_output_file(
            str(root / "simplwin.project.json"), suffixes=(".json",)
        )
        lock = _safe_output_file(str(root / "simplwin.lock.json"), suffixes=(".json",))
        output = _new_output(output_name)
        store = _candidate_store(lock)
    return _native_build(
        "compile_native_candidate",
        {
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(root),
            "store": str(store),
            "output": str(output),
            "work_root": _scratch_root(),
            "offline": offline,
        },
        integrity_remedy=(
            "call compile_native_project with this bundle's simplwin.project.json and simplwin.lock.json "
            "and allow_integrity_errors=true"
        ),
    )


@mcp.tool()
def compare_lpz_artifacts(before_lpz: str, after_lpz: str) -> dict[str, Any]:
    """Compare two `.lpz` files in your output folder part by part; returns one status, which does not say they behave the same.

    `identical`: same bytes. `classified-rebuild-variance-only`: only fields every rebuild
    changes differ. `core-matched`: logic records and signal table match; the rest differs
    only by stamps, packed source and rebuilt module assemblies. `different`: content or
    structure differs. `unclassified`: a difference it cannot explain.
    """

    before = _safe_output_file(before_lpz, suffixes=(".lpz",))
    after = _safe_output_file(after_lpz, suffixes=(".lpz",))
    return _controller_data(
        "artifact.lpz.compare",
        {"before_path": str(before), "after_path": str(after)},
    )


@mcp.tool()
@_review_execution()
def attribute_build_packages(
    baseline_lpz: SkipValidation[str], control_lpz: SkipValidation[str],
    edited_lpz: SkipValidation[str], baseline_source_unchanged: SkipValidation[bool] = False,
    section: SkipValidation[str] = "summary", offset: SkipValidation[int] = 0,
    limit: SkipValidation[int] = 10, expected_report_sha256: SkipValidation[str | None] = None,
) -> dict[str, Any]:
    """Compare three LPZs in your output namespace; pages are at most 8 KiB.

    Source equality
    with the historical baseline is a caller assertion, false by default.
    Sections are summary, manifest and boot_scalars. Use next_offset and the
    returned report_sha256 on later pages to refuse changed inputs. Association
    with the control or edit establishes neither causation nor runtime behavior.
    """
    invalid = "build-attribution-inputs-invalid"
    errors = {}
    if type(baseline_source_unchanged) is not bool:
        errors["baseline_source_unchanged"] = "expected a boolean"
    if section not in ("summary", "manifest", "boot_scalars"):
        errors["section"] = "expected summary, manifest or boot_scalars"
    if type(offset) is not int or not 0 <= offset <= 512:
        errors["offset"] = "expected an integer from 0 through 512"
    elif section == "summary" and offset != 0:
        errors["offset"] = "must be zero for the summary section"
    if type(limit) is not int or not 1 <= limit <= 20:
        errors["limit"] = "expected an integer from 1 through 20"
    if expected_report_sha256 is not None and (
        not isinstance(expected_report_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_report_sha256)
    ):
        errors["expected_report_sha256"] = "expected a lowercase SHA-256 digest"
    if errors:
        raise _refusal(invalid, input_errors=errors)
    payload = {}
    for key, value in (("baseline_lpz", baseline_lpz), ("control_lpz", control_lpz), ("edited_lpz", edited_lpz)):
        with _input_field(invalid, key, "expected an existing .lpz file in your output namespace"):
            _bounded_discovery_text(value, key, 1024)
            payload[key] = str(_safe_output_file(value, suffixes=(".lpz",), create_namespace=False))
    return _controller_report(
        "artifact.build.attribute", {
            **payload, "baseline_source_unchanged": baseline_source_unchanged,
            "section": section, "offset": offset, "limit": limit, "expected_report_sha256": expected_report_sha256,
        }, tool="attribute_build_packages", invalid=invalid, allow_failure_report=False, field_errors={
            "build-attribution-report-drift": ("expected_report_sha256", "does not match the current report"),
            "build-attribution-offset-invalid": ("offset", "exceeds the number of rows in this section"),
            **{f"build-attribution-{stage}-lpz-invalid": (f"{stage}_lpz", "could not read a valid LPZ package")
               for stage in ("baseline", "control", "edited")},
        },
    )


@mcp.tool()
@_review_execution()
def prepare_managed_inputs(
    project_manifest: SkipValidation[str], project_lock: SkipValidation[str], output_name: SkipValidation[str],
    authorize_write: SkipValidation[bool] = False,
    interface_search_roots: SkipValidation[list[str] | None] = None,
    include_project_inputs: SkipValidation[bool] = True,
) -> dict[str, Any]:
    """Collect the `.ush` and `.clz` files a project's SIMPL+ modules need into the new directory `output_name`; returns `managed_lock` and `interface_search_roots` for `lint_program`.

    It looks beside the entrypoint, then in `interface_search_roots`; conflicting copies are
    refused. A `.ush` paired by name is not proof of its source. Pass `authorize_write=true`.
    """
    invalid = "managed-inputs-invalid"
    errors = {}
    if authorize_write is not True:
        errors["authorize_write"] = "must be true to write the bundle"
    if type(include_project_inputs) is not bool:
        errors["include_project_inputs"] = "expected a boolean"
    if errors:
        raise _refusal(invalid, input_errors=errors)
    for key, value in (("project_manifest", project_manifest), ("project_lock", project_lock), ("output_name", output_name)):
        with _input_field(invalid, key, "expected nonempty single-line text of at most 1024 bytes"):
            _bounded_discovery_text(value, key, 1024)
    roots = []
    if interface_search_roots is not None:
        roots = _preparation_roots(invalid, "interface_search_roots", interface_search_roots)
    manifest, lock, store = _locked_project(project_manifest, project_lock, invalid=invalid)
    with _input_field(invalid, "output_name", "expected an unused directory name of at most 96 filename-safe characters"):
        output = _new_output(output_name)
    payload = {
        "manifest": str(manifest), "lock": str(lock), "store": str(store),
        "project_root": str(manifest.parent), "output": str(output),
        "authorize_write": True, "interface_search_roots": roots, "include_project_inputs": include_project_inputs,
    }
    report = _controller_report(
        "toolchain.managed.prepare", payload, tool="prepare_managed_inputs", invalid=invalid,
    )
    report = _redact_owner_paths_deep(report, *_extract_owner_paths(*payload.values()))
    if report.get("success") is True:
        report.update(managed_lock=f"{output_name}/managed.lock.json", interface_search_roots=[output_name],
                      receipt_path=f"{output_name}/preparation.json")
    return _terminal_result(
        "prepare_managed_inputs", report, limit=4_096, retain="overflow",
        next_action=(
            "Pass managed_lock and interface_search_roots to lint_program."
            if report.get("success") is True else ""
        ),
    )


@mcp.tool()
@_review_execution()
def prepare_ir_inputs(
    program_smw: SkipValidation[str], output_name: SkipValidation[str],
    authorize_write: SkipValidation[bool] = False,
    ir_stock_archive: SkipValidation[str | None] = None,
    ir_stock_search_roots: SkipValidation[list[str] | None] = None,
    ir_user_search_roots: SkipValidation[list[str] | None] = None,
    ir_project_search_roots: SkipValidation[list[str] | None] = None,
) -> dict[str, Any]:
    """Resolve the IR drivers a program declares and write a lock of their bytes to the new `.json` file `output_name`; returns `lock_path`, or the missing and ambiguous drivers.

    Give the installation's `cresirdb.zip` as `ir_stock_archive` or `ir_stock_search_roots`,
    plus any user and project roots, all under the installation folder. Pass
    `authorize_write=true`.
    """
    invalid = "ir-inputs-invalid"
    if authorize_write is not True:
        raise _refusal(invalid, input_errors={"authorize_write": "must be true to write the lock"})
    with _input_field(invalid, "program_smw", "expected a visible .smw. Call discover_programs to list programs and pass a returned handle"):
        _bounded_discovery_text(program_smw, "program_smw", 1024)
        source = _resolve_reference(program_smw, suffixes=(".smw",))[0]
    with _input_field(invalid, "output_name", "expected an unused filename ending in .json in your output namespace"):
        _bounded_discovery_text(output_name, "output_name", 1024)
        destination = _new_output_index(output_name)
    payload: dict[str, Any] = {"smw": str(source), "output": str(destination), "authorize_write": True}
    if ir_stock_archive is not None:
        with _input_field(invalid, "ir_stock_archive", "expected an existing archive under the installation root"):
            _bounded_discovery_text(ir_stock_archive, "ir_stock_archive", 1024)
            payload["ir_stock_archive"] = str(_safe_toolchain_path(ir_stock_archive))
    for key, values in (
        ("ir_stock_search_roots", ir_stock_search_roots),
        ("ir_user_search_roots", ir_user_search_roots),
        ("ir_project_search_roots", ir_project_search_roots),
    ):
        if values is not None:
            payload[key] = _preparation_roots(invalid, key, values)
    report = _controller_report(
        "toolchain.ir.prepare", payload, tool="prepare_ir_inputs", invalid=invalid,
    )
    report = _redact_owner_paths_deep(report, *_extract_owner_paths(*payload.values()),
                                      str(source.parent), str(_toolchain().root), str(OUTPUT_ROOT))
    if report.get("success") is True:
        report["lock_path"] = output_name
    return _terminal_result(
        "prepare_ir_inputs", report, limit=4_096, retain="overflow",
        next_action=(
            "lock_path records the resolved drivers; adopt_program_project takes the same IR roots."
            if report.get("success") is True else ""
        ),
    )


@mcp.tool()
def build_home_package(
    project_manifest: str,
    project_lock: str,
    output_name: str,
    provider: str,
    authorize_write: StrictBool = False,
    timeout_seconds: int = 600,
) -> dict[str, Any]:
    """Build a locked Crestron Home DLL and package with the local licensed SDK.

    The manifest and lock must share an authorized programs directory. The
    package is published in a new caller-owned output directory. The profile
    selects generated .dat metadata or existing locked carriage. The .NET SDK
    path is server-owned configuration.
    """

    if provider != "ide" or authorize_write is not True:
        raise ValueError("Home build requires provider ide and authorize_write=true")
    if type(timeout_seconds) is not int or not 30 <= timeout_seconds <= 3600:
        raise ValueError("timeout_seconds must be an integer from 30 to 3600")
    if not HOME_DOTNET or not Path(HOME_DOTNET).is_absolute() or not Path(HOME_DOTNET).is_file():
        raise ValueError("server Home .NET SDK is not configured")
    manifest = _safe_path(project_manifest, suffixes=(".json",))
    lock = _safe_path(project_lock, suffixes=(".json",))
    if lock.parent != manifest.parent:
        raise ValueError("Home project manifest and lock must share one programs directory")
    output = _new_output(output_name)
    return _controller_data(
        "home.driver.build.package",
        {
            "provider": provider,
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(ASSET_STORE_ROOT),
            "output": str(output),
            "dotnet": HOME_DOTNET,
            "timeout_seconds": timeout_seconds,
        },
        redact_owner_paths=True,
    )


def _home_package_name(receipt: Path, default: str) -> str:
    """The one .pkg a Home build receipt lists, so a driver with its own name is found; the site layout's name otherwise."""

    from simplwin_home.importer import MAX_RECEIPT_BYTES

    if receipt.is_symlink() or not receipt.is_file() or receipt.stat().st_size > MAX_RECEIPT_BYTES:
        return default
    try:
        artifacts = json.loads(receipt.read_text(encoding="utf-8")).get("artifacts")
    except (OSError, ValueError, AttributeError):
        return default
    listed = [item.get("relative_path") for item in artifacts if isinstance(item, dict)] if isinstance(artifacts, list) else []
    packages = [name for name in listed if isinstance(name, str) and name.endswith(".pkg") and name == Path(name).name]
    return packages[0] if len(packages) == 1 else default


def _home_import_inputs(package_output: str, host: str) -> dict[str, Any]:
    try:
        directory = _existing_output_dir(package_output)
    except ValueError:
        raise ValueError(
            "package_output must be an existing build directory directly under the caller's output root"
        ) from None
    from simplwin_home.layout import home_names

    receipt = directory / "build-result.json"
    package_name = _home_package_name(receipt, home_names().package)
    package = directory / package_name
    for path in (package, receipt):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"package_output must hold {package_name} and build-result.json")
    return {
        "package": str(package),
        "build_receipt": str(receipt),
        "host": _check_host(host),
        "port": 22,
        "known_hosts": str(_require_known_hosts()),
    }


def _home_import(payload: dict[str, Any]) -> dict[str, Any]:
    outcome = controller.execute("home.driver.import", payload, authorize_live=True)
    if outcome.data:
        return dict(outcome.data)
    reason = _redact_owner_paths(outcome.reason, *_extract_owner_paths(*payload.values()))
    raise RuntimeError(f"home.driver.import refused: {outcome.result_kind}: {reason}")


@mcp.tool()
def plan_home_package_import(package_output: str, host: str) -> dict[str, Any]:
    """Plan an offline handoff of a built Home .pkg to a Home import folder.

    Reads only the caller's build output and the server's pinned known_hosts.
    The returned plan binds package, receipt, driver identity, target and the
    fixed User/ThirdPartyDrivers/Import destination under `plan_sha256`.
    """

    return _home_import({"action": "plan", **_home_import_inputs(package_output, host)})


@mcp.tool()
def handoff_home_package_import(
    package_output: str,
    host: str,
    plan_sha256: str,
    authorize_write: StrictBool = False,
    timeout_seconds: int = 20,
) -> dict[str, Any]:
    """Hand a planned Home .pkg to the Home import folder over one pinned SFTP session.

    Requires authorize_write=true and an unchanged plan. Stages in /user,
    verifies the exact bytes, and renames into the import folder without
    replacing an existing file. The receipt reports the file handoff only:
    catalog import, activation, running version and rollback are not claimed.
    """

    if authorize_write is not True:
        raise ValueError("Home package handoff requires authorize_write=true")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise ValueError("timeout_seconds must be an integer from 1 to 60")
    payload = _home_import_inputs(package_output, host)
    _require_pass()
    payload.update({
        "action": "handoff",
        "expected_plan_sha256": plan_sha256,
        "authorize_write": True,
        "username": CRESTRON_USER,
        "credential_ref": "env-dev:CRESTRON_PASS",
        "timeout_seconds": timeout_seconds,
    })
    return _home_import(payload)


@mcp.tool()
def compile_native_simplsharp_project(
    project_manifest: str,
    project_lock: str,
    output_name: str,
    offline: bool = True,
    deadline_seconds: int = 60,
) -> dict[str, Any]:
    """Build the locked SIMPL# assembly and symbols; a lock with the SIMPL# CPZ profile also produces a processor archive.

    Only the C# entrypoints the project lock records are compiled; no packages are restored.
    The server chooses the toolchain.
    """

    manifest = _safe_path(project_manifest, suffixes=(".json",))
    lock = _safe_path(project_lock, suffixes=(".json",))
    output = _new_output(output_name)
    return _controller_data(
        "module.compile.simplsharp.native",
        {
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(ASSET_STORE_ROOT),
            "output": str(output),
            "work_root": _scratch_root(),
            "offline": offline,
            "deadline_seconds": deadline_seconds,
        },
        allow_failure_report=True,
    )


@mcp.tool()
def package_simplsharp_clz(
    name: str,
    assembly: str,
    output_name: str,
    minimum_firmware: str,
    documentation: str | None = None,
    dependencies: dict[str, str] | None = None,
    resources: dict[str, str] | None = None,
    version: str = "0.0.0.0",
    compiler_rev: str = "",
    replace_sha256: str | None = None,
    series: Literal[3, 4] | None = None,
) -> dict[str, Any]:
    """Package compiled assemblies as a CLZ and return the package report.

    Every input is an explicit path under the programs folder, and each dependency or
    resource maps one archive member name to one path. Set series=3 to check
    Compact Framework references and embedded signatures. Supply signed
    3-Series DLLs from the Crestron SIMPL# plugin.
    """

    main = _safe_path(assembly, suffixes=(".dll", ".exe"))
    docs = _safe_path(documentation) if documentation is not None else None

    def confined(mapping: dict[str, str] | None) -> dict[str, str]:
        return {
            member: str(_safe_path(source).relative_to(PROGRAMS_ROOT))
            for member, source in (mapping or {}).items()
        }

    output = _clz_output(output_name, replace_sha256)
    return _controller_data(
        "module.package.simplsharp.clz",
        {
            "name": name,
            "input_root": str(PROGRAMS_ROOT),
            "assembly": str(main.relative_to(PROGRAMS_ROOT)),
            "documentation": (
                str(docs.relative_to(PROGRAMS_ROOT)) if docs is not None else None
            ),
            "dependencies": confined(dependencies),
            "resources": confined(resources),
            **({"series": series} if series is not None else {}),
            "minimum_firmware": minimum_firmware,
            "version": version,
            "compiler_rev": compiler_rev,
            "output": str(output),
            "replace_sha256": replace_sha256,
        },
        allow_failure_report=True,
    )


MAX_PREVIEW_ASSEMBLIES = max_preview_assembly_count()


def _assembly_set(assemblies: list[str], label: str) -> list[str]:
    if not assemblies:
        raise ValueError(f"{label} must name at least one assembly")
    if len(assemblies) > MAX_PREVIEW_ASSEMBLIES:
        raise ValueError(
            f"{label} may name at most {MAX_PREVIEW_ASSEMBLIES} assemblies"
        )
    return [
        str(_safe_path(item, suffixes=(".dll", ".exe"))) for item in assemblies
    ]


@mcp.tool()
def preview_simplplus_headers(assemblies: list[str]) -> dict[str, Any]:
    """Preview the SIMPL+ headers a set of managed assemblies would produce; returns the headers, or only the reasons the set is refused.

    Each assembly is an explicit path under the programs folder. The header is generated
    from metadata, not by Crestron's SPlusCC, and its banner says so.
    """

    return _controller_data(
        "module.preview.simplplus.headers",
        {"assemblies": _assembly_set(assemblies, "assemblies")},
        allow_failure_report=True,
    )


@mcp.tool()
def diff_simplplus_headers(
    baseline_assemblies: list[str], upgrade_assemblies: list[str]
) -> dict[str, Any]:
    """Diff two managed assembly sets as emulated SIMPL+ headers.

    Use this to see what a dependency upgrade does to the SIMPL+ surface
    before compiling: the unified header diff, the version-independent type
    and member deltas, and which assembly-safety findings the upgrade
    introduces or resolves. If either set fails to preview completely, the
    whole diff refuses and returns no header text or deltas.
    """

    return _controller_data(
        "module.diff.simplplus.headers",
        {
            "baseline": _assembly_set(baseline_assemblies, "baseline_assemblies"),
            "upgrade": _assembly_set(upgrade_assemblies, "upgrade_assemblies"),
        },
        allow_failure_report=True,
    )


@mcp.tool()
def describe_program(program: str) -> dict[str, Any]:
    """Summarize a program: header, object counts, every device, and every module instance with its handle and pin counts.

    `program` is a `discover_programs` handle or a `.smw` or `.sig` path under the programs
    folder. A large program answers with hundreds of kilobytes. On a program of unknown
    size, call `program_inspection_page(section="summary")` first for the counts.
    """
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    value = _controller_data(
        "program.parse", {"path": str(smw)}, redact_owner_paths=resolved["is_handle"]
    )
    value["path"] = resolved["reference"]
    return value


@mcp.tool()
def program_semantic_identities(program: str) -> dict[str, Any]:
    """Return every symbol's semantic identity, keyed by the symbol handle that `read_program`, `read_symbol` and `describe_program` show.

    Copy `expected_symbol_semantic_sha256` unchanged into a `simplwin.program-edit` plan that
    changes an existing symbol (v4, v5, v10 or v11). It is not the record digest or the
    whole-program digest.
    """
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    value = dict(
        _controller_data(
            "program.parse",
            {"path": str(smw), "action": "semantic-identities"},
            redact_owner_paths=resolved["is_handle"],
        )
    )
    value["path"] = resolved["reference"]
    return value


@mcp.tool()
def find_module_instances(program: str, module_pattern: str) -> list[dict[str, Any]]:
    """Find module instances whose name matches a regex; returns each with its wired signals.

    Use it to locate every instance of a module and what it connects to. For a module
    upgrade, use `program_inspection_page(section="module_instances")`, which matches the
    exact module file and pages the bindings.
    """
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    result = _controller_data(
        "program.parse",
        {
            "path": str(smw),
            "action": "find-modules",
            "pattern": module_pattern,
        },
        redact_owner_paths=resolved["is_handle"],
    )
    return list(result["modules"])


def _program_inspection_page_impl(
    program: str,
    section: str = "summary",
    module_filename: str | None = None,
    symbol_handle: StrictInt | None = None,
    limit: StrictInt = bounded_discovery.DEFAULT_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Match module instances by the same filename identity as upgrade preparation."""

    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    payload: dict[str, Any] = {
        "path": str(smw),
        "action": "inspection-collection",
        "section": section,
    }
    if module_filename is not None:
        payload["module_filename"] = module_filename
    if symbol_handle is not None:
        payload["symbol_handle"] = symbol_handle
    collection = _controller_data(
        "program.parse",
        payload,
        redact_owner_paths=resolved["is_handle"],
    )
    rows = list(collection["rows"])
    summary = dict(collection["summary"])
    snapshot = str(collection["snapshot_sha256"])
    query_binding = str(collection["query_binding"])
    resource = f"program-inspection:{resolved['reference']}"
    after, page_key = _collection_cursor_state(
        cursor,
        resource=resource,
        snapshot=snapshot,
        query=query_binding,
        section=section,
    )
    return bounded_discovery.page_collection(
        schema_version="simplwin.program-inspection-page/v1",
        projection="program_inspection",
        section=section,
        query=query_binding,
        snapshot_sha256=snapshot,
        rows=rows,
        limit=limit,
        after=after,
        mint_cursor=_collection_cursor_minter(
            resource=resource,
            snapshot=snapshot,
            query=query_binding,
            section=section,
            key=page_key,
        ),
        extra={"program": resolved["reference"], "summary": summary},
    )


@mcp.tool()
def program_inspection_page(
    program: StrictStr,
    section: StrictStr = "summary",
    module_filename: StrictStr | None = None,
    symbol_handle: StrictInt | None = None,
    limit: StrictInt = bounded_discovery.DEFAULT_LIMIT,
    cursor: StrictStr | None = None,
) -> dict[str, Any]:
    """Page one section of a program (summary, symbols, module_instances, inputs, outputs, parameters); returns `items` and `next_cursor`.

    `symbols` lists each symbol's handle and `parent_handle`. `inputs`, `outputs` and
    `parameters` need `symbol_handle` and list its pins with their signal handles.
    `module_instances` needs an exact `module_filename` and lists the UMC instances of that
    file; the list is complete only when `collection_complete` is true. `limit` is 1 to 100.
    `program` must be under the programs folder.
    """

    from simplwin_controller.discovery import INSPECTION_SECTION_REFUSAL, INSPECTION_SECTIONS

    program = _bounded_discovery_text(program, "program", 1_024)
    section = _bounded_discovery_text(section, "section", 64)
    if section not in INSPECTION_SECTIONS:
        raise ValueError(INSPECTION_SECTION_REFUSAL)
    if module_filename is not None:
        module_filename = _bounded_discovery_text(
            module_filename, "module_filename", 1_024
        )
    if cursor is not None:
        cursor = _bounded_discovery_text(cursor, "cursor", 4_096)
    return _bounded_discovery_call(
        lambda: _program_inspection_page_impl(
            program, section, module_filename, symbol_handle, limit, cursor
        )
    )


@mcp.tool()
def program_resume_context(
    program: SkipValidation[str], receipt: SkipValidation[str | None] = None
) -> dict[str, Any]:
    """Summarize what is recorded about a program handle; returns typed facts and content digests in at most 8 KiB. Contacts nothing and authorizes nothing.

    `receipt` optionally names, relative to your output folder, a processor-transaction
    attestation whose candidate is this program; its recorded facts are added. Installed
    state, owner, topology and tests are always reported unknown.
    """

    from simplwin_controller.resume import MAX_CANONICAL_BYTES, REFUSAL_CODES, ResumeContextError

    try:
        program = _bounded_discovery_text(program, "program", 1_024)
        if receipt is not None:
            receipt = _bounded_discovery_text(receipt, "receipt", 1_024)
            if Path(receipt).is_absolute():
                raise ValueError("receipt must be relative to the output namespace")
        source, _reference, _is_handle = _resolve_reference(program, suffixes=(".smw",))
        payload = {"path": str(source), "action": "resume-context"}
        if receipt is not None:
            path = _safe_output_file(receipt, suffixes=(".json",), create_namespace=False)
            access.note_output_path(path, receipt)
            payload["receipt"] = str(path)
        result = controller.execute("program.parse", payload)
        if not result.success:
            if result.reason in REFUSAL_CODES:
                raise ResumeContextError(result.reason)
            raise ValueError("resume controller request failed")
        value = dict(result.data)
        value["program"] = _program_handle(source.relative_to(PROGRAMS_ROOT).as_posix())
        if bounded_discovery.canonical_size(value) > MAX_CANONICAL_BYTES:
            raise ResumeContextError("resume-context-too-large")
        return value
    except ResumeContextError as exc:
        if str(exc) in REFUSAL_CODES:
            raise
        raise ValueError("resume context request could not be completed") from None
    except access.AccessDenied:
        raise
    except Exception:
        raise ValueError("resume context request could not be completed") from None


@mcp.tool()
def get_module_pins(umc_path: str) -> dict[str, Any]:
    """Parse a .umc (user macro) or .smw and return its module instances'
    I/O surface (inputs/outputs/parameters). Useful before wiring edits.
    `umc_path` also accepts a `discover_programs` handle for the .smw case."""
    p, reference, is_handle = _resolve_reference(
        str(umc_path), suffixes=(".umc", ".smw")
    )
    result = _controller_data(
        "program.parse",
        {"path": str(p), "action": "module-surface"},
        redact_owner_paths=is_handle,
    )
    result["path"] = reference
    return result


@mcp.tool()
@_site_description
def read_program(
    program: str,
    mode: str = "outline",
    subtree: str | None = None,
    max_pins: int = 24,
    expand: int = 0,
) -> str:
    """Render a program as a source listing nested by subsystem; returns text showing each block's symbol handle as `h<handle>`.

    `mode="outline"`, the default, lists one line per block, so a large program gives tens of
    kilobytes; `"full"` adds wired signals and parameters; `"logic"` writes each block as
    `signal = expression`. `subtree`, part of a subsystem name, keeps any mode to that
    subsystem. SIMPL+ pin names come from
    the `.ush` beside the module (`Ipaddress='{text.example_address}'`, not `P5=...`); signal
    names are decoded by the {text.prefix_owner} prefix taxonomy.
    """
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    return str(
        _controller_data(
            "program.render",
            {
                "path": str(smw),
                "mode": mode,
                "subtree": subtree,
                "max_pins": max_pins,
                "expand": expand,
            },
            redact_owner_paths=resolved["is_handle"],
        )["text"]
    )


@mcp.tool()
def read_symbol(program: str, handle: int) -> str:
    """Full wiring detail for one logic block (symbol handle): its module
    name/version/carriage, parameters (named where resolvable), and every
    wired input/output with the connected signal name, type, and decoded
    class. `handle` is the number read_program shows as `h<handle>`.
    `program` must be under the programs folder."""
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    return str(
        _controller_data(
            "program.render",
            {"path": str(smw), "symbol_handle": handle},
            redact_owner_paths=resolved["is_handle"],
        )["text"]
    )


@mcp.tool()
def program_config_report(
    program: str,
    schema_path: str | None = None,
    example_schema: bool = False,
    limit: int = 20_000,
    cci_config_path: str | None = None,
    cci_processor_handle: StrictInt | None = None,
) -> dict[str, Any]:
    """List every logic instance's parameters with its subsystem; returns the inventory and, with a relationship schema, which identifiers each parameter claims or refers to.

    `schema_path` is a `simplwin.config-relationship-schema/v1` file under the programs
    folder; `example_schema=true` uses the shipped example. References are graded resolved,
    dangling, cross_scope or ambiguous. Passwords are masked. `cci_config_path` with
    `cci_processor_handle` compares saved CCI configuration. `limit` (1 to 20000) is the most
    logic instances the program may hold; a larger program is refused, not cut short.
    """
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    payload: dict[str, Any] = {
        "path": str(smw),
        "limit": limit,
        "example_schema": example_schema,
    }
    if schema_path is not None:
        payload["schema"] = str(_safe_path(schema_path, suffixes=(".json",)))
    if cci_config_path is not None:
        payload["cci_config"] = str(_safe_path(cci_config_path, suffixes=(".ccp", ".json")))
    if cci_processor_handle is not None:
        payload["cci_processor_handle"] = cci_processor_handle
    return _controller_data(
        "program.config.report", payload, redact_owner_paths=resolved["is_handle"]
    )


@mcp.tool()
def trace_signal(
    program: str,
    signal: str,
    direction: str = "forward",
    depth: int = 2,
    max_branch: int = 12,
) -> str:
    """Trace what a signal feeds or what drives it, hop by hop; returns the tree as text.

    `signal` is a name, part of one, or a handle; `direction` is "forward", "backward" or
    "both". A module's inputs are assumed to reach all its outputs, so the result shows what
    may be affected, not proven cause.
    """
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    return str(
        _controller_data(
            "program.trace",
            {
                "path": str(smw),
                "signal": signal,
                "direction": direction,
                "depth": depth,
                "max_branch": max_branch,
            },
            redact_owner_paths=resolved["is_handle"],
        )["text"]
    )


OUTPUT_ARTIFACT_SUFFIXES = (".smw", ".json", ".lpz", ".sig", ".cpz", ".clz", ".txt")
OUTPUT_ARTIFACT_MAX_BYTES = 8 * 1024 * 1024
OUTPUT_ARTIFACT_CHUNK_BYTES = 8192
PROGRAM_ARCHIVE_SUFFIXES = (".zip", ".asv")


def _require_program_archive(artifact: Path) -> None:
    # The same reader also serves field sessions. Only edit-build clients can fetch source archives.
    context = access.current()
    if os.environ.get("SIMPLWIN_FIELD_ONLY") == "1" or (
        context is not None and not context.principal.grant.permits_operation(access.EDIT_BUILD)
    ):
        raise ValueError("program archive downloads require edit-build access")
    directory = artifact.parent
    if directory.parent != _existing_output_root() or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", directory.name):
        raise ValueError("expected a program archive in its output directory")
    name = artifact.name.casefold()
    if name.endswith(".smw.asv"):
        other = name.removesuffix(".smw.asv") + ".zip"
    elif name.endswith(".zip"):
        other = name.removesuffix(".zip") + ".smw.asv"
    else:
        raise ValueError("expected a program archive or its .smw.ASV recovery copy")
    if not any(p.name.casefold() == other and not p.is_symlink() and p.is_file() for p in directory.iterdir()):
        raise ValueError("the program archive and its recovery copy must be together")


@mcp.tool()
def read_output_artifact(
    path: str, offset: SkipValidation[int] = 0, length: SkipValidation[int] = 8192,
    expected_sha256: SkipValidation[str | None] = None,
) -> dict[str, Any]:
    """Read up to 8192 bytes of a file this server wrote to your output folder; returns `content_base64`, the chunk's and the file's sha256, and `next_offset`.

    `path` is relative to your output folder. Join the decoded chunks in order, passing the
    file's sha256 as `expected_sha256`. Limit 8 MiB per file. Edit-build clients can also
    fetch the ZIP and .smw.ASV pair from `create_program_archive`.
    """

    import base64
    import hashlib
    from smw_parser.bounded_io import read_bounded

    if (
        type(offset) is not int or offset < 0
        or type(length) is not int or not 1 <= length <= OUTPUT_ARTIFACT_CHUNK_BYTES
        or (expected_sha256 is not None and (
            not isinstance(expected_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None
        ))
        or (offset > 0 and expected_sha256 is None)
    ):
        raise ValueError("invalid artifact page; continuation requires expected_sha256")
    _bounded_discovery_text(path, "path", 1024)
    try:
        artifact = _safe_output_file(
            path, suffixes=OUTPUT_ARTIFACT_SUFFIXES + PROGRAM_ARCHIVE_SUFFIXES, create_namespace=False
        )
    except _MissingOutput as missing:
        parts = missing.relative.parts
        root = _existing_output_root()
        nearby = PurePosixPath(parts[0], "artifacts", *parts[1:]) if len(parts) > 1 else None
        if root is not None and nearby is not None and parts[1] != "artifacts" and (root / nearby).is_file():
            raise ValueError(f"{missing}; {nearby.as_posix()} is there") from None
        raise ValueError(str(missing)) from None
    if artifact.suffix.casefold() in PROGRAM_ARCHIVE_SUFFIXES:
        _require_program_archive(artifact)
    size = artifact.stat().st_size
    if size > OUTPUT_ARTIFACT_MAX_BYTES:
        raise ValueError(f"artifact is {size} bytes; the limit is {OUTPUT_ARTIFACT_MAX_BYTES}")
    data = read_bounded(artifact, maximum=OUTPUT_ARTIFACT_MAX_BYTES)
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and expected_sha256 != digest:
        raise ValueError("artifact changed; restart from offset 0")
    if offset > len(data):
        raise ValueError("artifact offset exceeds file size")
    # Reserve space for an escaped path in both MCP payload representations.
    chunk_limit = min(length, OUTPUT_ARTIFACT_CHUNK_BYTES - 2 * len(path.encode("utf-8")))
    chunk = data[offset : offset + chunk_limit]
    end = offset + len(chunk)
    return {
        "path": path,
        "size": len(data),
        "sha256": digest,
        "offset": offset,
        "length": len(chunk),
        "next_offset": end if end < len(data) else None,
        "chunk_sha256": hashlib.sha256(chunk).hexdigest(),
        "content_base64": base64.b64encode(chunk).decode("ascii"),
    }


@mcp.tool()
def lint_program(
    program: str,
    symbol_library: dict[str, Any] | None = None,
    symbol_library_search_roots: list[str] | None = None,
    splus_managed_lock: str | None = None,
    splus_interface_search_roots: list[str] | None = None,
    splus_interface_authority: str | None = None,
    project_manifest: str | None = None,
    project_lock: str | None = None,
    rule_set: str = "structural",
) -> dict[str, Any]:
    """Lint a program's structure; returns typed findings, even with structural errors. Unparseable source is an error.

    Structural lint flags missing drivers and destinations with the signal's Sg handle.
    Use `rule_set="organization"` for advice on folders and comments.
    `rule_set="integrity"` uses the SIMPL Windows IDE's severities and messages. Optional
    checks, each when all its fields are given: `symbol_library` with
    `symbol_library_search_roots`; `splus_managed_lock` with `splus_interface_search_roots`
    from `prepare_managed_inputs`, WARN unless `splus_interface_authority` is
    "operator-attested-authored"; `project_manifest` with `project_lock`, for the project's
    entrypoint. A `program` in your outputs needs its `project_manifest` and `project_lock`.
    """

    if (project_manifest is None) != (project_lock is None):
        raise ValueError("project_manifest and project_lock must be supplied together")
    module_payload = {}
    if project_manifest is not None:
        manifest, lock, store = _locked_project(project_manifest, project_lock)
        module_payload = {
            "module_manifest": str(manifest), "module_lock": str(lock), "module_store": str(store),
        }
        if identity.is_program_handle(program):
            resolved = _resolve_program(program)
        else:
            resolved = {"smw": _dual_root_input(program, suffix=".smw"), "reference": program, "is_handle": False}
    else:
        resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    payload: dict[str, Any] = {"path": str(smw), **module_payload}
    if rule_set != "structural":
        payload["rule_set"] = rule_set
    if symbol_library is not None:
        payload["symbol_library"] = symbol_library
    if symbol_library_search_roots is not None:
        payload["symbol_library_search_roots"] = symbol_library_search_roots
    if splus_managed_lock is not None:
        payload["splus_managed_lock"] = str(_safe_managed_lock_path(splus_managed_lock))
    if splus_interface_search_roots is not None:
        payload["splus_interface_search_roots"] = _safe_managed_roots(splus_interface_search_roots)
    if splus_interface_authority is not None:
        payload["splus_interface_authority"] = splus_interface_authority
    result = _controller_data(
        "program.lint",
        payload,
        allow_failure_report=True,
        redact_owner_paths=resolved["is_handle"],
    )
    result["path"] = resolved["reference"]
    return result


@mcp.tool()
def device_endpoints(program: str) -> dict[str, Any]:
    """List the IP and serial connection modules in a program with address, port and transport, worst first; for a device that communicates but does not control.

    `status`: "invalid" (blank, placeholder or malformed address; a deploy blocker), "warn"
    (a hostname that needs site DNS), "unresolved" (check by hand), "db_backed" (the address
    is in the Crestron device record, not read here) or "ok". Unrecognized modules are not
    listed.
    """
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    result = _controller_data(
        "model.device_endpoints",
        {"path": str(smw)},
        redact_owner_paths=resolved["is_handle"],
    )
    result["path"] = resolved["reference"]
    return result


def _no_sig(program: str) -> str:
    return (f"no .sig found for {program!r}; put the program's compiled .sig beside its .smw in the programs "
            "folder, or use trace_signal, which reads the .smw alone")


@mcp.tool()
def resolve_signal(program: str, query: str) -> list[dict[str, Any]]:
    """Resolve a signal name (substring or regex) to its runtime signum, type,
    and source from the program's .sig file. Returns all matches, including named
    // signals. `source` distinguishes top-level signals from symbol internals.
    A signal with stimable=false can still be inspected. Verify direction and
    authorization before any stimulus. Runtime signums differ from .smw handles."""
    resolved = _resolve_program(program)
    sig_path = resolved["sig"]
    if sig_path is None:
        raise FileNotFoundError(_no_sig(program))
    result = _controller_data(
        "signal.resolve",
        {"path": str(sig_path), "action": "resolve", "query": query, "limit": 4096},
        redact_owner_paths=resolved["is_handle"],
    )
    return list(result["signals"])


@mcp.tool()
def get_signal_map(program: str, limit: int = 10000) -> dict[str, Any]:
    """Full name→{signum, type, source} map for the program's .sig file.
    Results are explicitly bounded and report truncation for large programs;
    prefer resolve_signal/search_signals for targeted lookups."""
    resolved = _resolve_program(program)
    sig_path = resolved["sig"]
    if sig_path is None:
        raise FileNotFoundError(_no_sig(program))
    result = _controller_data(
        "signal.resolve",
        {"path": str(sig_path), "action": "map", "limit": limit},
        redact_owner_paths=resolved["is_handle"],
    )
    result["path"] = resolved["reference"]
    return result


@mcp.tool()
def search_signals(program: str, pattern: str, limit: int = 50) -> dict[str, Any]:
    """Regex search across signal names in the program's .sig; returns up to
    `limit` matches sorted by name, plus the total match count."""
    resolved = _resolve_program(program)
    sig_path = resolved["sig"]
    if sig_path is None:
        raise FileNotFoundError(_no_sig(program))
    result = _controller_data(
        "signal.resolve",
        {
            "path": str(sig_path),
            "action": "search",
            "query": pattern,
            "limit": limit,
        },
        redact_owner_paths=resolved["is_handle"],
    )
    result["path"] = resolved["reference"]
    return result


@mcp.tool()
@_site_description
def inspect_target_route(host: str, node: Annotated[str | None, Field(alias=_ROUTE_ARGUMENT)] = None) -> dict[str, Any]:
    """Show a granted target's configured route and required SSH pin without connecting.

    `{route_argument}` checks the selected node; it cannot change server routing.
    Named host aliases can distinguish the same private IP at different sites.
    The result identifies the destination and node-scoped known_hosts name.
    Reachability, host-key verification and authentication remain untested.
    """
    host = _check_host(host)
    port = _host_policy(host)[1].port if TARGET_POLICIES else 22
    return _controller_data(
        "processor.route.inspect",
        {"host": host, "port": port, "expected_node": node},
    )


@mcp.tool()
def diagnose_processor(
    host: str,
    slot: int,
    timeout_seconds: int = 8,
    error_log: bool = False,
    log_offset: int = 0,
    log_limit: int = 50,
    console_seconds: int = 0,
    contains: str = "",
) -> dict[str, Any]:
    """Read a processor's health and one slot's program over one SSH session; returns ver, appstat, proginfo, who and taskstat. Writes nothing.

    `error_log=true` adds the slot's error-log entries, newest last, `log_limit` per page;
    pass `next_offset` as `log_offset` for older ones. `console_seconds` (1-30) adds console
    lines printed unprompted during the wait, such as SIMPL# `CrestronConsole` output.
    `contains` filters both. A SIMPL# slot reports `command_unavailable` for proginfo.
    """

    host = _check_host(host)
    if type(slot) is not int or not 1 <= slot <= 10:
        raise ValueError("slot must be from 1 to 10")
    _check_policy_slot(host, slot)
    context = access.current()
    if context is not None:
        context.require_slot(host, slot)
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 12:
        raise ValueError("timeout_seconds must be from 1 to 12")
    if type(error_log) is not bool:
        raise ValueError("error_log must be true or false")
    if type(log_offset) is not int or not 0 <= log_offset <= 100_000:
        raise ValueError("log_offset must be from 0 to 100000")
    if type(log_limit) is not int or not 1 <= log_limit <= 100:
        raise ValueError("log_limit must be from 1 to 100")
    if type(console_seconds) is not int or not 0 <= console_seconds <= 30:
        raise ValueError("console_seconds must be from 0 to 30")
    if not isinstance(contains, str) or len(contains) > 128 or any(ch in contains for ch in "\r\n\x00"):
        raise ValueError("contains must be one line of at most 128 characters")
    log_options: dict[str, Any] = {}
    if error_log:
        log_options.update(error_log=True, log_offset=log_offset, log_limit=log_limit)
    if console_seconds:
        log_options["console_seconds"] = console_seconds
    if contains and log_options:
        log_options["contains"] = contains
    _require_pass()
    known_hosts = _require_known_hosts()
    outcome = controller.execute(
        "processor.diagnostics.snapshot",
        {
            "host": host, "port": 22, "slot": slot,
            "username": CRESTRON_USER,
            "credential_ref": "env-dev:CRESTRON_PASS",
            "known_hosts": str(known_hosts),
            "timeout_seconds": timeout_seconds,
            **log_options,
        },
        authorize_live=True,
    )
    if outcome.data:
        return dict(outcome.data)
    raise RuntimeError(f"processor diagnostics refused: {outcome.result_kind}")


@mcp.tool(annotations={"readOnlyHint": True})
def panel_screenshot(host: str) -> ToolResult:
    """Capture the touch panel display as a PNG. Returns the image, its output filename, size in bytes and capture time."""
    from simplwin_session.panel import capture_screenshot

    host = _check_host(host)
    port = _host_policy(host)[1].port if TARGET_POLICIES else 22
    root = _output_root().absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("panel capture requires an existing output root")
    name = f"panel-{secrets.token_hex(16)}.png"
    path = access.note_output_path(root / name, name)
    image = capture_screenshot(host, port=port, known_hosts=_require_known_hosts())
    metadata = image.save(path)
    metadata["path"] = name
    return ToolResult(
        content=[json.dumps(metadata), Image(data=image.png, format="png").to_image_content()],
        structured_content=metadata,
    )


def _require_live_approval(authorize_live: bool) -> None:
    if authorize_live is not True:
        raise ValueError("operator approval and authorize_live=true are required for this action")


def _deployment_mode(plan_only: bool | None, authorize_live: bool) -> bool:
    if plan_only is not None and type(plan_only) is not bool:
        raise ValueError("plan_only must be a boolean")
    if plan_only is True and authorize_live is True:
        raise ValueError("plan_only=true conflicts with authorize_live=true")
    if plan_only is False or authorize_live is not False:
        _require_live_approval(authorize_live)
    return not authorize_live


def _integer_in_range(label: str, value: Any, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{label} must be an integer from {minimum} to {maximum}")
    return value


def _signum(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", value) or int(value, 16) == 0:
        raise ValueError("a nonzero hexadecimal runtime signum such as 0x0325 is required")
    return f"0x{int(value, 16):04X}"


def _validated_stim_steps(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not 1 <= len(steps) <= 512:
        raise ValueError("supply from 1 to 512 stimulus or sleep steps")
    validated = []
    for step in steps:
        if not isinstance(step, dict):
            raise ValueError("each stimulus step must be an object")
        if "command" in step:
            raise ValueError("a raw console command is not a stim step")
        if step.keys() == {"sleep_ms"}:
            validated.append({"sleep_ms": _integer_in_range("sleep_ms", step["sleep_ms"], 0, 60_000)})
        elif step.keys() == {"stim", "value"}:
            validated.append({"stim": _signum(step["stim"]), "value": _integer_in_range("value", step["value"], 0, 65535)})
        elif step.keys() in ({"stim"}, {"stim", "pulse_ms"}):
            validated.append({
                "stim": _signum(step["stim"]),
                "pulse_ms": _integer_in_range("pulse_ms", step.get("pulse_ms", 100), 0, 60_000),
            })
        else:
            raise ValueError("supply sleep_ms alone or stim with at most one of pulse_ms and value")
    return validated


def _watch_window(seconds: float) -> None:
    if type(seconds) not in (int, float) or not 0 <= seconds <= 300:
        raise ValueError("watch duration must be between 0 and 300 seconds")


def _bench_client(host: str, *, read_only: bool = False) -> "ctpdbg.CtpClient":
    if not read_only:
        _refuse_policy_unbindable()
    client = ctpdbg.CtpClient(
        host=_check_host(host),
        username=CRESTRON_USER,
        password=_require_pass(),
        transport="ssh",
        known_hosts=CRESTRON_KNOWN_HOSTS,
    )
    client.connect(timeout=10.0)
    return client


@mcp.tool()
def bench_health(host: str) -> dict[str, Any]:
    """Checks connectivity and authentication, then reads firmware and program status. Returns reachability, auth status, firmware version, and the running program. Password is taken from the server environment."""
    # Resolve target policy before the reachability handler so authorization refusals keep their identity.
    host = _check_host(host)
    info: dict[str, Any] = {"host": host, "reachable": False, "auth_ok": False}
    try:
        client = _bench_client(host, read_only=True)
    except Exception as e:
        info["error"] = f"{type(e).__name__}: {e}"
        if "auth" in str(e).lower():
            info["reachable"] = True
        return info
    info["reachable"] = True
    info["auth_ok"] = True
    info["prompt"] = client.prompt
    try:
        info["version"] = client.run_command("ver", timeout=8.0).strip()
        info["appstat"] = client.run_command("appstat", timeout=8.0).strip()
    except Exception as e:
        info["error"] = f"connected but command failed: {e}"
    finally:
        client.close()
    return info


@mcp.tool()
def send_console_command(
    host: str, command: str, slot: StrictInt = DEFAULT_SLOT,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Send one raw text-console command to the processor and return its
    output. For one-off diagnostics (ver, appstat, progcomments:N, etc.).
    The slot argument is ignored. A raw command can affect the whole processor.
    Requires `authorize_live=true` after operator approval for this action.
    """
    _require_live_approval(authorize_live)
    if not command.strip() or not command.isprintable():
        raise ValueError("command must be one printable line")
    client = _bench_client(host)
    try:
        return {
            "host": host,
            "command": command,
            "output": client.run_command(command, timeout=12.0),
        }
    finally:
        client.close()


@mcp.tool()
def stim_digital(
    host: str, signum_hex: str, slot: StrictInt = DEFAULT_SLOT, pulse_ms: StrictInt = 100,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Fire a digital signal on the processor via setsignal. `signum_hex` is
    the RUNTIME signum (from resolve_signal, e.g. "0x0325"). With pulse_ms>0
    sends a pulse up to 60000 ms. pulse_ms=0 sets a steady 1.
    Requires `authorize_live=true` after operator approval for this action.
    """
    _require_live_approval(authorize_live)
    _integer_in_range("slot", slot, 1, 10)
    _integer_in_range("pulse_ms", pulse_ms, 0, 60_000)
    signum_hex = _signum(signum_hex)
    val = f"p{pulse_ms}" if pulse_ms else "1"
    cmd = f"setsignal:{slot} {signum_hex} {val}"
    client = _bench_client(host)
    try:
        return {
            "host": host,
            "sent": cmd,
            "echo": client.run_command(cmd, timeout=8.0).strip(),
        }
    finally:
        client.close()


@mcp.tool()
def stim_analog(
    host: str, signum_hex: str, value: StrictInt, slot: StrictInt = DEFAULT_SLOT,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Set an analog signal (0-65535) on the processor via setsignal.
    `signum_hex` is the runtime signum from resolve_signal.
    Requires `authorize_live=true` after operator approval for this action.
    """
    _require_live_approval(authorize_live)
    _integer_in_range("slot", slot, 1, 10)
    _integer_in_range("value", value, 0, 65535)
    signum_hex = _signum(signum_hex)
    cmd = f"setsignal:{slot} {signum_hex} {value}"
    client = _bench_client(host)
    try:
        return {
            "host": host,
            "sent": cmd,
            "echo": client.run_command(cmd, timeout=8.0).strip(),
        }
    finally:
        client.close()


def _annotate_names(
    events: list[dict], sig_doc: "sig_parser.SigDocument | None"
) -> None:
    if sig_doc is None:
        return
    for ev in events:
        signum = ev.get("signum")
        if signum is not None and signum in sig_doc.by_signum:
            ev["name"] = sig_doc.by_signum[signum].name


@mcp.tool()
def watch_signals(
    host: str,
    seconds: float = 10.0,
    slot: StrictInt = DEFAULT_SLOT,
    program: str | None = None,
) -> dict[str, Any]:
    """Capture every signal change on the processor for `seconds`; returns the events.

    Pass `program` (a `.sig` or `.smw` path) to name the signals. Only changes are reported,
    so a quiet signal does not appear: drive a stimulus or panel action during the window.
    For a signal's current value, use `scenario_probe`. The watch lasts up to 300 seconds.
    """
    _integer_in_range("slot", slot, 1, 10)
    _watch_window(seconds)
    sig_doc = None
    if program:
        resolved = _resolve_program(program)
        sp = resolved["sig"]
        if sp:
            sig_doc = _diagnose(resolved["is_handle"], sig_parser.parse_sig, sp)
    client = _bench_client(host)
    events: list[dict] = []
    try:
        client.run_command(f"dbgsignal:{slot} all on", timeout=8.0)
        deadline = time.time() + max(0.5, seconds)
        for line in client.lines(timeout=max(0.5, seconds)):
            if time.time() > deadline:
                break
            ev = ctpdbg.parse_signal_line(line)
            if ev:
                events.append(ev)
    finally:
        try:
            client.run_command(f"dbgsignal:{slot} reset", timeout=5.0)
        except Exception:
            pass
        client.close()
    _annotate_names(events, sig_doc)
    return {
        "host": host,
        "seconds": seconds,
        "event_count": len(events),
        "events": events,
    }


@mcp.tool()
def bench_stim_sequence(
    host: str,
    steps: list[dict[str, Any]],
    watch_sec: float = 5.0,
    slot: StrictInt = DEFAULT_SLOT,
    program: str | None = None,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Send raw signal stimuli to a bench processor while watching; returns the signal events seen. Asserts, restores and checks nothing.

    Steps are {"stim": "0x0325", "pulse_ms": 100} (digital pulse), {"stim": "0x0324",
    "value": 32768} (analog) or {"sleep_ms": 500}, with raw signal numbers. `program` names
    the events. Supply up to 512 steps. Timings range from 0 to 60000 ms per step,
    with up to 300 seconds of observation. `scenario_probe` attempts signal restoration.

    Requires `authorize_live=true` after operator approval for this action.
    """
    _require_live_approval(authorize_live)
    _integer_in_range("slot", slot, 1, 10)
    _watch_window(watch_sec)
    steps = _validated_stim_steps(steps)
    sig_doc = None
    if program:
        resolved = _resolve_program(program)
        sp = resolved["sig"]
        if sp:
            sig_doc = _diagnose(resolved["is_handle"], sig_parser.parse_sig, sp)
    client = _bench_client(host)
    events: list[dict] = []
    log: list[str] = []
    import threading

    stop = threading.Event()

    def _reader():
        for line in client.lines(timeout=watch_sec + 2.0):
            if stop.is_set():
                return
            ev = ctpdbg.parse_signal_line(line)
            if ev:
                events.append(ev)

    try:
        client.run_command(f"dbgsignal:{slot} all on", timeout=8.0)
        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        for step in steps:
            if "sleep_ms" in step:
                time.sleep(int(step["sleep_ms"]) / 1000.0)
            else:
                sig = step["stim"]
                if "value" in step:
                    cmd = f"setsignal:{slot} {sig} {int(step['value'])}"
                else:
                    pm = int(step.get("pulse_ms", 100))
                    cmd = f"setsignal:{slot} {sig} " + (f"p{pm}" if pm > 0 else "1")
                log.append(f"stim {cmd}")
                client.run_command(cmd, timeout=8.0)
        time.sleep(watch_sec)
    finally:
        stop.set()
        try:
            client.run_command(f"dbgsignal:{slot} reset", timeout=5.0)
        except Exception:
            pass
        client.close()
    _annotate_names(events, sig_doc)
    return {
        "host": host,
        "steps_run": log,
        "event_count": len(events),
        "events": events,
    }


@mcp.tool()
def panel_stim(
    host: str,
    program: str,
    presses: list[Any],
    watch: list[str] | None = None,
    pulse_ms: StrictInt = 150,
    settle_ms: StrictInt = 700,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Pulse or set, in order, the program signals a touch panel would drive; returns the signal changes seen. Restores nothing and checks no program identity.

    A bare name in `presses` pulses a digital; {"signal": "<name>", "value": N} sets an
    analog. `watch` limits what is reported. A set signal is not a physical press.

    Requires `authorize_live=true` after operator approval for this action.
    """
    _require_live_approval(authorize_live)
    _integer_in_range("pulse_ms", pulse_ms, 0, 60_000)
    _integer_in_range("settle_ms", settle_ms, 0, 60_000)
    resolved = _resolve_program(program)
    sigp = resolved["sig"]
    if sigp is None:
        raise FileNotFoundError(f"no .sig for {program!r} (needed to resolve signums)")
    doc = _diagnose(resolved["is_handle"], sig_parser.parse_sig, sigp)
    by_name = {e.name: e for e in doc.entries}
    steps: list[dict[str, Any]] = []
    pressed: list[dict[str, Any]] = []
    for p in presses:
        if not isinstance(p, str):
            if not isinstance(p, dict) or p.keys() != {"signal", "value"} or not isinstance(p["signal"], str):
                raise ValueError("supply a signal name or an object with signal and value")
            _integer_in_range("value", p["value"], 0, 65535)
        name = p if isinstance(p, str) else p["signal"]
        val = None if isinstance(p, str) else p.get("value")
        e = by_name.get(name)
        if e is None:
            raise ValueError(f"signal not found in .sig: {name!r}")
        if val is None:
            steps.append({"stim": e.signum_hex, "pulse_ms": pulse_ms})
            pressed.append({"signal": name, "signum": e.signum_hex, "kind": "pulse"})
        else:
            steps.append({"stim": e.signum_hex, "value": int(val)})
            pressed.append(
                {
                    "signal": name,
                    "signum": e.signum_hex,
                    "kind": "analog",
                    "value": int(val),
                }
            )
        steps.append({"sleep_ms": settle_ms})
    res = bench_stim_sequence(host, steps, watch_sec=2.0, program=program, authorize_live=authorize_live)
    noise = re.compile(
        r"clock|timestamp|tod|time_of_day|sun(rise|set|et)|poll|_tick|heartbeat", re.I
    )
    seen: dict[str, Any] = {}
    for ev in res["events"]:
        nm = ev.get("name")
        if nm:
            seen[nm] = ev.get("value")
    if watch:
        responses = [
            {"signal": n, "value": seen.get(n), "observed": n in seen} for n in watch
        ]
    else:
        responses = [
            {"signal": n, "value": v} for n, v in seen.items() if not noise.search(n)
        ]
    return {
        "host": host,
        "pressed": pressed,
        "responses": responses,
        "raw_event_count": res["event_count"],
        "note": (
            "program signal changes only; panel input and device output are not measured."
        ),
    }


@mcp.tool()
def device_connectivity(host: str, program: str) -> dict[str, Any]:
    """Compare a running program's configured device endpoints with the processor's open TCP sessions; returns a `verdict` per device and `live_peers`.

    `verdict`: CONNECTED, NOT CONNECTED (no live session: device down, or wrong address or
    port), MISCONFIGURED (blank or placeholder address) or UNKNOWN. A configured address
    absent while another peer is present usually means a stale address.
    """
    resolved = _resolve_program(program)
    smw = resolved["smw"]
    if smw is None:
        raise FileNotFoundError(f"no .smw found for {program!r}")
    rows, peers = _diagnose(
        resolved["is_handle"],
        device_connectivity_lib.run,
        host,
        smw,
        lambda target: _bench_client(target, read_only=True),
    )
    connected = sum(1 for r in rows if r["tcp_connected"])
    problems = sum(1 for r in rows if not r["verdict"].startswith("CONNECTED"))
    return {
        "host": host,
        "program": resolved["reference"],
        "live_peers": peers,
        "summary": {"total": len(rows), "connected": connected, "problems": problems},
        "endpoints": rows,
    }


@mcp.tool()
def deploy_program(
    host: str,
    lpz_path: str,
    build_result_path: str,
    project_lock: str,
    rollback_lpz_path: str,
    target_policy: str,
    actor_id: str,
    acknowledge_source_freshness_unproven: StrictBool = False,
    slot: StrictInt = DEFAULT_SLOT,
    truth_table_scenario: str | None = None,
    record_name: str | None = None,
    plan_only: StrictBool | None = None,
    running_compiled_on: str | None = None,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Load an existing `.lpz` from your output folder on a target slot, reloading the running program if a check fails; returns the deployment `record`.

    Prefer `build_and_deploy_program`. This tool cannot prove the `.lpz` matches current
    source, so it needs `acknowledge_source_freshness_unproven=true`. `rollback_lpz_path`
    must be the program the slot runs now. `plan_only=true` runs the checks that need no
    contact. `running_compiled_on` can flag a mismatch. Only a live check verifies installed files.

    Plans by default. Only set `authorize_live=true` after approval for this load.
    """

    plan_only = _deployment_mode(plan_only, authorize_live)
    if acknowledge_source_freshness_unproven is not True:
        raise ValueError(
            "deploy_program deploys a pre-existing artifact that this "
            "invocation cannot prove reflects current source; pass "
            "acknowledge_source_freshness_unproven=True to proceed, or use "
            "build_and_deploy_program for a same-invocation build"
        )
    if not plan_only:
        _require_pass()
    known_hosts = _require_known_hosts()
    target = _check_host(host)
    record = _record_path(record_name, "deploy-plan" if plan_only else "deploy")
    lpz = _safe_output_file(lpz_path, suffixes=(".lpz",))
    build_result = _safe_output_file(build_result_path, suffixes=(".json",))
    lock = _project_file(project_lock)[0]
    rollback = _project_file(rollback_lpz_path, suffixes=(".lpz",))[0]
    policy = _target_policy(target_policy)
    truth_table = (
        _project_file(truth_table_scenario)[0]
        if truth_table_scenario is not None
        else None
    )
    if plan_only:
        from simpl_uploader.deploy_plan import plan_deploy

        return _plan_record(
            plan_deploy(
                lpz_path=lpz,
                build_result_path=build_result,
                lock_path=lock,
                rollback_lpz_path=rollback,
                target_policy_path=policy,
                truth_table_path=truth_table,
                actor_id=actor_id,
                slot=slot,
                user=CRESTRON_USER,
                known_hosts=known_hosts,
                running_compiled_on=running_compiled_on,
            ),
            record,
        )
    if running_compiled_on is not None:
        raise ValueError("running_compiled_on is for plan_only; a deployment reads the slot itself")
    outcome = controller.execute(
        "program.deploy",
        {
            "action": "run",
            "acknowledge_source_freshness_unproven": True,
            "host": target,
            "lpz_path": str(lpz),
            "build_result": str(build_result),
            "lock": str(lock),
            "rollback_lpz_path": str(rollback),
            "target_policy": str(policy),
            "truth_table_path": str(truth_table) if truth_table is not None else None,
            "actor_id": actor_id,
            "user": CRESTRON_USER,
            "password_env": "CRESTRON_PASS",
            "known_hosts": str(known_hosts),
            "slot": slot,
            "verify": True,
        },
        authorize_live=True,
    )
    return _with_record(outcome, record, freshness_in_record=True)


@mcp.tool()
def build_and_deploy_program(
    host: str,
    project_manifest: str,
    project_lock: str,
    build_output_name: str,
    rollback_lpz_path: str,
    target_policy: str,
    actor_id: str,
    slot: StrictInt = DEFAULT_SLOT,
    truth_table_scenario: str | None = None,
    offline: bool = True,
    record_name: str | None = None,
    plan_only: StrictBool | None = None,
    running_compiled_on: str | None = None,
    allow_integrity_errors: bool = False,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Build a locked project in `build_output_name` and plan a load. A live load attempts rollback if a check fails.

    Adopt the project with `target_policy` and `rollback_lpz_path` (the program the slot runs
    now), and pass `offline=false` for an adopted project. Check the record for
    `rolled_back` or `rollback_failed`. `plan_only=true` builds and runs the checks that need
    no contact. `running_compiled_on` can flag a mismatch. Slot contents are checked live.

    Plans by default. Only set `authorize_live=true` after approval for this load.
    """

    plan_only = _deployment_mode(plan_only, authorize_live)
    if not plan_only:
        _require_pass()
    known_hosts = _require_known_hosts()
    target = _check_host(host)
    record = _record_path(record_name, "deploy-plan" if plan_only else "deploy")
    manifest, lock, store = _locked_project(project_manifest, project_lock)
    build_output = _new_output(build_output_name)
    rollback = _project_file(rollback_lpz_path, suffixes=(".lpz",))[0]
    policy = _target_policy(target_policy)
    truth_table = (
        _project_file(truth_table_scenario)[0]
        if truth_table_scenario is not None
        else None
    )
    if plan_only:
        from simpl_uploader.build_deploy import build_and_deploy_transactional

        planned = build_and_deploy_transactional(
            manifest_path=manifest,
            lock_path=lock,
            store_path=store,
            build_output_dir=build_output,
            rollback_lpz_path=rollback,
            target_policy_path=policy,
            truth_table_path=truth_table,
            actor_id=actor_id,
            user=CRESTRON_USER,
            password="",
            known_hosts=known_hosts,
            slot=slot,
            project_root=manifest.parent,
            work_root=_scratch_root(),
            offline=offline,
            plan_only=True,
            allow_integrity_errors=allow_integrity_errors,
            running_compiled_on=running_compiled_on,
        )
        return _plan_record(planned.to_dict(), record)
    if running_compiled_on is not None:
        raise ValueError("running_compiled_on is for plan_only; a deployment reads the slot itself")
    outcome = controller.execute(
        "program.deploy",
        {
            "action": "build-and-deploy",
            "host": target,
            "manifest": str(manifest),
            "lock": str(lock),
            "project_root": str(manifest.parent),
            "store": str(store),
            "build_output": str(build_output),
            "work_root": _scratch_root(),
            "offline": offline,
            **({"allow_integrity_errors": True} if allow_integrity_errors else {}),
            "rollback_lpz_path": str(rollback),
            "target_policy": str(policy),
            "truth_table_path": str(truth_table) if truth_table is not None else None,
            "actor_id": actor_id,
            "user": CRESTRON_USER,
            "password_env": "CRESTRON_PASS",
            "known_hosts": str(known_hosts),
            "slot": slot,
            "verify": True,
        },
        authorize_live=True,
    )
    return _with_record(outcome, record)


@mcp.tool()
def restore_rollback(
    host: str,
    project_lock: str,
    rollback_lpz_path: str,
    target_policy: str,
    actor_id: str,
    slot: StrictInt = DEFAULT_SLOT,
    record_name: str | None = None,
    current_lpz_path: str | None = None,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Load the rollback `.lpz` a project lock pins back onto a slot; returns `restored`, or why not, and the `record`.

    Supply the deployed candidate as `current_lpz_path` to replace it. If omitted, the slot
    must already match the locked rollback LPZ. The tool checks every installed file.

    Requires `authorize_live=true` after operator approval for this action.
    """

    _require_live_approval(authorize_live)
    _require_pass()
    known_hosts = _require_known_hosts()
    target = _check_host(host)
    record = _record_path(record_name, "restore")
    lock = _project_file(project_lock)[0]
    rollback = _project_file(rollback_lpz_path, suffixes=(".lpz",))[0]
    policy = _target_policy(target_policy)
    outcome = controller.execute(
        "program.deploy",
        {
            "action": "restore-rollback",
            **({"current_lpz_path": str(_project_file(current_lpz_path, suffixes=(".lpz",))[0])}
               if current_lpz_path is not None else {}),
            "host": target,
            "lock": str(lock),
            "rollback_lpz_path": str(rollback),
            "target_policy": str(policy),
            "actor_id": actor_id,
            "user": CRESTRON_USER,
            "password_env": "CRESTRON_PASS",
            "known_hosts": str(known_hosts),
            "slot": slot,
            "verify": True,
        },
        authorize_live=True,
    )
    return _with_record(outcome, record)


def _transaction_bindings(
    transaction_document: str,
    package_path: str,
    build_result_path: str,
    source: str,
    scenario: str,
    target_policy: str,
    project: str | None,
    project_lock: str | None,
) -> tuple[dict[str, Any], bool]:
    source_path, _reference, is_handle = _resolve_reference(source, suffixes=(".smw",))
    bindings = {
        "transaction": str(_document_file(transaction_document, "transaction")),
        "package": str(_safe_output_file(package_path, suffixes=(".lpz", ".cpz"))),
        "build_result": str(_safe_output_file(build_result_path, suffixes=(".json",))),
        "source": str(source_path),
        "scenario": str(_document_file(scenario, "scenario")),
        "target_policy": str(_target_policy(target_policy)),
        "known_hosts": str(_require_known_hosts()),
    }
    if project is not None:
        bindings["project"] = str(_safe_path(project, suffixes=(".json",)))
    if project_lock is not None:
        bindings["lock"] = str(_safe_path(project_lock, suffixes=(".json",)))
    return bindings, is_handle


def _candidate_entrypoint(manifest_path: Path) -> str:
    try:
        declared = json.loads(manifest_path.read_bytes())["entrypoints"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"candidate manifest is unreadable: {exc}") from exc
    if (
        not isinstance(declared, list)
        or len(declared) != 1
        or not isinstance(declared[0], str)
        or not declared[0]
    ):
        raise ValueError("candidate manifest must declare exactly one entrypoint")
    entrypoint = declared[0]
    # Raw JSON bypasses ProjectManifest validation, so recheck the logical path before joining it.
    parts = PurePosixPath(entrypoint).parts
    if (
        "\\" in entrypoint
        or "\x00" in entrypoint
        or PurePosixPath(entrypoint).is_absolute()
        or any(part in {"", ".", ".."} for part in parts)
    ):
        raise ValueError("candidate manifest entrypoint is not a bounded relative path")
    return entrypoint


def _candidate_transaction_bindings(
    transaction_document: str,
    candidate_root: str,
    scenario: str,
    target_policy: str,
) -> dict[str, Any]:
    root = _existing_output_dir(candidate_root)
    manifest = _safe_output_file(
        str(root / "simplwin.project.json"), suffixes=(".json",)
    )
    lock = _safe_output_file(str(root / "simplwin.lock.json"), suffixes=(".json",))
    entrypoint = _candidate_entrypoint(manifest)
    source = _safe_output_file(
        str(root.joinpath(*PurePosixPath(entrypoint).parts)), suffixes=(".smw",)
    )
    artifacts_dir = root / "artifacts"
    if artifacts_dir.is_symlink() or not artifacts_dir.is_dir():
        raise ValueError("candidate_root has no artifacts directory")
    lpz_names = sorted(
        p.name
        for p in artifacts_dir.iterdir()
        if p.is_file() and p.suffix.lower() == ".lpz"
    )
    if len(lpz_names) != 1:
        raise ValueError(
            "candidate_root artifacts directory must contain exactly one .lpz file"
        )
    package = _safe_output_file(
        str(artifacts_dir / lpz_names[0]), suffixes=(".lpz", ".cpz")
    )
    build_result = _safe_output_file(
        str(artifacts_dir / "compile-result.json"), suffixes=(".json",)
    )
    return {
        "transaction": str(_document_file(transaction_document, "transaction")),
        "package": str(package),
        "build_result": str(build_result),
        "source": str(source),
        "scenario": str(_document_file(scenario, "scenario")),
        "target_policy": str(_target_policy(target_policy)),
        "known_hosts": str(_require_known_hosts()),
        "project": str(manifest),
        "lock": str(lock),
    }


@mcp.tool()
def transaction_validate(
    host: str,
    transaction_document: str,
    package_path: str,
    build_result_path: str,
    source: str,
    scenario: str,
    target_policy: str,
    preserve_name: str,
    project: str | None = None,
    project_lock: str | None = None,
) -> dict[str, Any]:
    """Check a processor trial offline and list the commands it may send.

    Use `simplwin transaction draft` to write the document. A trial runs a scenario
    and refuses any policy that requires a locked digital truth table.
    """

    bindings, is_handle = _transaction_bindings(
        transaction_document,
        package_path,
        build_result_path,
        source,
        scenario,
        target_policy,
        project,
        project_lock,
    )
    payload = {
        "action": "validate",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin transaction validate"),
        "preserve_to": str(_new_output(preserve_name)),
        **bindings,
    }
    return _execute_with_redaction(
        "processor.transaction", payload, is_handle=is_handle
    )


@mcp.tool()
def transaction_run(
    host: str,
    transaction_document: str,
    package_path: str,
    build_result_path: str,
    source: str,
    scenario: str,
    target_policy: str,
    output_name: str,
    project: str | None = None,
    project_lock: str | None = None,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Try a candidate in a running lab slot and attempt to restore the original program.

    Use `transaction_validate` first. A trial cannot satisfy a required digital truth table.
    Check `data.verdict`, `data.gates.restore` and `data.gates.independent_verification`
    before retrying. The run's files go in the new directory `output_name`.

    Requires `authorize_live=true` after operator approval for this action.
    """

    _require_live_approval(authorize_live)
    _require_pass()
    outputs = _new_output(output_name)
    bindings, is_handle = _transaction_bindings(
        transaction_document,
        package_path,
        build_result_path,
        source,
        scenario,
        target_policy,
        project,
        project_lock,
    )
    _bind_document_targets(bindings["transaction"], bindings["scenario"])
    payload = {
        "action": "run",
        "host": _check_host(host),
        "preserve_to": str(outputs / "incumbent"),
        "attestation": str(outputs / "attestation.json"),
        "result": str(outputs / "scenario-result.json"),
        "transcript": str(outputs / "transcript.json"),
        "username": CRESTRON_USER,
        "credential_ref": "env-dev:CRESTRON_PASS",
        **bindings,
    }
    outputs.mkdir()
    return _execute_with_redaction(
        "processor.transaction", payload, is_handle=is_handle
    )


@mcp.tool()
def transaction_validate_candidate(
    host: str,
    transaction_document: str,
    candidate_root: str,
    scenario: str,
    target_policy: str,
    preserve_name: str,
) -> dict[str, Any]:
    """`transaction_validate` for an edit bundle: the package, build result, source, project and lock are read from `candidate_root`. Contacts nothing.

    `candidate_root` is the `output_name` given to `bundle_program_edit_intent` or
    `bundle_program_edit`. `transaction_document`, `scenario` and `target_policy` stay under
    the programs folder.
    """

    payload = {
        "action": "validate",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin transaction validate"),
        "preserve_to": str(_new_output(preserve_name)),
        **_candidate_transaction_bindings(
            transaction_document, candidate_root, scenario, target_policy
        ),
    }
    return controller.execute(
        "processor.transaction", payload, authorize_live=True
    ).to_dict()


@mcp.tool()
def transaction_run_candidate(
    host: str,
    transaction_document: str,
    candidate_root: str,
    scenario: str,
    target_policy: str,
    output_name: str,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Try an edit bundle in a running lab slot using the build and lock in `candidate_root`.

    Use `transaction_validate_candidate` first. A trial cannot satisfy a required digital truth table.
    `candidate_root` names the bundle. Keep `transaction_document`, `scenario` and `target_policy`
    under the programs folder. Check `data.verdict`, `data.gates.restore` and
    `data.gates.independent_verification` before retrying. The run's files go in `output_name`.

    Requires `authorize_live=true` after operator approval for this action.
    """

    _require_live_approval(authorize_live)
    _require_pass()
    outputs = _new_output(output_name)
    bindings = _candidate_transaction_bindings(
        transaction_document, candidate_root, scenario, target_policy
    )
    _bind_document_targets(bindings["transaction"], bindings["scenario"])
    payload = {
        "action": "run",
        "host": _check_host(host),
        "preserve_to": str(outputs / "incumbent"),
        "attestation": str(outputs / "attestation.json"),
        "result": str(outputs / "scenario-result.json"),
        "transcript": str(outputs / "transcript.json"),
        "username": CRESTRON_USER,
        "credential_ref": "env-dev:CRESTRON_PASS",
        **bindings,
    }
    outputs.mkdir()
    return controller.execute(
        "processor.transaction", payload, authorize_live=True
    ).to_dict()


@mcp.tool()
def transaction_replay(
    host: str,
    attestation: str,
    scenario: str | None = None,
    result: str | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    """Recompute a transaction attestation's verdict offline; returns the recomputed verdict.

    The recorded verdict is checked, never trusted; with the scenario result it binds, the
    scenario's assertions are replayed from the recorded observations. `source` also takes a
    `discover_programs` handle.
    """

    payload: dict[str, Any] = {
        "action": "replay",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin transaction replay"),
        "attestation": str(_safe_output_file(attestation, suffixes=(".json",))),
    }
    is_handle = False
    if scenario is not None:
        payload["scenario"] = str(_document_file(scenario, "scenario"))
    if result is not None:
        payload["result"] = str(_safe_output_file(result, suffixes=(".json",)))
    if source is not None:
        source_path, _reference, is_handle = _resolve_reference(
            source, suffixes=(".smw",)
        )
        payload["source"] = str(source_path)
    return _execute_with_redaction(
        "processor.transaction", payload, is_handle=is_handle
    )


def _scenario_bindings(
    source: str,
    scenario: str,
    vendor_sig: str | None,
    project: str | None,
    project_lock: str | None,
) -> tuple[dict[str, Any], bool]:
    """Only the source of a scenario binding can be named by a discovery handle."""

    source_path, _reference, is_handle = _resolve_reference(source, suffixes=(".smw",))
    bindings = {
        "source": str(source_path),
        "scenario": str(_document_file(scenario, "scenario")),
    }
    if vendor_sig is not None:
        bindings["vendor_sig"] = str(_binding_input(vendor_sig, suffix=".sig"))
    if project is not None:
        bindings["project"] = str(_safe_path(project, suffixes=(".json",)))
    if project_lock is not None:
        bindings["lock"] = str(_safe_path(project_lock, suffixes=(".json",)))
    return bindings, is_handle


@mcp.tool()
def scenario_contract(
    host: str,
    source: str,
    vendor_sig: str | None = None,
) -> dict[str, Any]:
    """Derive the typed signal contract of a locked source or a `.sig` file; returns the contract, its digest and how it was derived. Contacts nothing.

    `source` also takes a `discover_programs` handle.
    """

    source_path, _reference, is_handle = _resolve_reference(source, suffixes=(".smw",))
    payload: dict[str, Any] = {
        "action": "contract",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin scenario contract"),
        "source": str(source_path),
    }
    if vendor_sig is not None:
        payload["vendor_sig"] = str(_binding_input(vendor_sig, suffix=".sig"))
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


@mcp.tool()
def scenario_resolve(
    host: str,
    source: str,
    names: list[str],
    vendor_sig: str | None = None,
    for_stimulus: bool = False,
) -> dict[str, Any]:
    """Look up signal names in a program; returns each name's signal number, type, direction and whether the console may set it, or why it cannot be used. Contacts nothing.

    Unknown, ambiguous and reserved names, and with `for_stimulus=true` names the program
    drives, are refused by name. Do not keep the numbers: a recompile moves them.
    """

    source_path, _reference, is_handle = _resolve_reference(source, suffixes=(".smw",))
    payload: dict[str, Any] = {
        "action": "resolve",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin scenario resolve"),
        "source": str(source_path),
        "names": list(names),
        "for_stimulus": bool(for_stimulus),
    }
    if vendor_sig is not None:
        payload["vendor_sig"] = str(_binding_input(vendor_sig, suffix=".sig"))
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


@mcp.tool()
def scenario_probe(
    host: str,
    source: str,
    output_name: str,
    deploy_record: str,
    project_lock: str,
    target_policy: str,
    build_result: str,
    identity_fields: dict[str, str] | None = None,
    read: list[str] | None = None,
    stimulus: list[dict[str, Any]] | None = None,
    slot: int | None = None,
    settle_ms: int = 250,
    vendor_sig: str | None = None,
    port: int | None = None,
    plan_only: StrictBool = False,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Read named signals on a deployed program and optionally drive them; returns each value, or why it could not be read.

    Pass the `deploy_record` from `build_and_deploy_program` or `deploy_program`, the
    `build_result` it used, the project's `project_lock` and `target_policy`, and the
    deployed `source`. The slot's compiled identity is checked first. An unreadable value is
    reported unavailable, never 0. Each `stimulus` write ({"name", "value", "type"}) is read
    back and restored afterwards, which does not undo what the equipment did.
    `plan_only=true` contacts nothing.

    A live stimulus requires `authorize_live=true` after operator approval.
    """

    if stimulus and not plan_only:
        _require_live_approval(authorize_live)
    source_path, is_handle = _program_source(source)
    record = str(_binding_input(deploy_record, suffix=".json"))
    _bind_document_targets(record)
    payload: dict[str, Any] = {
        "action": "probe",
        "host": _check_host(host),
        "source": str(source_path),
        "deploy_record": record,
        "lock": str(_project_file(project_lock)[0]),
        "target_policy": str(_target_policy(target_policy)),
        "build_result": str(_binding_input(build_result, suffix=".json")),
        "read": list(read or []),
        "stimulus": [dict(step) for step in (stimulus or [])],
        "settle_ms": settle_ms,
        "plan_only": bool(plan_only),
    }
    if identity_fields:
        payload["identity_fields"] = dict(identity_fields)
    if slot is not None:
        payload["slot"] = slot
    if vendor_sig is not None:
        payload["vendor_sig"] = str(_binding_input(vendor_sig, suffix=".sig"))
    if not plan_only:
        _require_pass()
        outputs = _new_output(output_name)
        payload.update(
            {
                "username": CRESTRON_USER,
                "credential_ref": "env-dev:CRESTRON_PASS",
                "known_hosts": str(_require_known_hosts()),
                "result": str(outputs / "probe-result.json"),
                "transcript": str(outputs / "transcript.json"),
            }
        )
        if port is not None:
            payload["port"] = port
    if not plan_only:
        outputs.mkdir()
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


@mcp.tool()
def scenario_watch(
    host: str,
    source: str,
    vendor_sig: str,
    target_policy: str,
    signals: list[str],
    duration_s: float,
    output_name: str,
    slot: int,
    deploy_record: str | None = None,
    project_lock: str | None = None,
    build_result: str | None = None,
    unverified: bool = False,
    port: int | None = None,
    plan_only: bool = False,
) -> dict[str, Any]:
    """Record named signals on a running program for `duration_s` seconds into the new directory `output_name`; returns the replayable record.

    `signals` are names from `vendor_sig`, the running program's `.sig`. Bind the run with
    `deploy_record`, `project_lock` and `build_result`, or pass `unverified=true`;
    `target_policy` is required either way. A dropped connection is re-entered with one
    login; a refused login ends the watch. `scenario_watch_replay` reads the record offline.
    """

    source_path, _reference, is_handle = _resolve_reference(source, suffixes=(".smw",))
    payload: dict[str, Any] = {
        "action": "watch",
        "host": _check_host(host),
        "source": str(source_path),
        "vendor_sig": str(_binding_input(vendor_sig, suffix=".sig")),
        "target_policy": str(_target_policy(target_policy)),
        "names": list(signals),
        "duration_s": duration_s,
        "slot": slot,
        "plan_only": bool(plan_only),
    }
    if deploy_record is not None:
        record = str(_binding_input(deploy_record, suffix=".json"))
        _bind_document_targets(record)
        payload["deploy_record"] = record
    if project_lock is not None:
        payload["lock"] = str(_safe_path(project_lock, suffixes=(".json",)))
    if build_result is not None:
        payload["build_result"] = str(_binding_input(build_result, suffix=".json"))
    if unverified:
        payload["unverified_slot"] = slot
    if port is not None:
        payload["port"] = port
    if not plan_only:
        _require_pass()
        outputs = _new_output(output_name)
        payload.update(
            {
                "username": CRESTRON_USER,
                "credential_ref": "env-dev:CRESTRON_PASS",
                "known_hosts": str(_require_known_hosts()),
                "record": str(outputs / "watch.jsonl"),
                "transcript": str(outputs / "transcript.json"),
            }
        )
    if not plan_only:
        outputs.mkdir()
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


@mcp.tool()
def scenario_watch_replay(
    host: str,
    record: str,
    vendor_sig: str | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    """Re-walk a watch record's hash chain and recompute its counts and final
    values, offline. With `vendor_sig` and `source`, also re-derive every
    watched name's signum and type from that table.
    """

    payload: dict[str, Any] = {
        "action": "watch-replay",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin scenario watch-replay"),
        "record": str(_safe_output_file(record, suffixes=(".jsonl",))),
    }
    is_handle = False
    if source is not None:
        source_path, _reference, is_handle = _resolve_reference(source, suffixes=(".smw",))
        payload["source"] = str(source_path)
    if vendor_sig is not None:
        payload["vendor_sig"] = str(_binding_input(vendor_sig, suffix=".sig"))
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


@mcp.tool()
def scenario_validate(
    host: str,
    scenario: str,
    source: str,
    vendor_sig: str | None = None,
    project: str | None = None,
    project_lock: str | None = None,
) -> dict[str, Any]:
    """Check a `simplwin.typed-scenario/v1` document against its source and contact nothing; returns the commands a run would send, or the refusal the run would raise.

    The CLI's `simplwin scenario draft` writes a valid document, and `docs/LOAD-AND-CHECK.md`
    names every step kind and field. `scenario_run` takes the same inputs. `source` also
    takes a `discover_programs` handle.
    """

    bindings, is_handle = _scenario_bindings(
        source, scenario, vendor_sig, project, project_lock
    )
    payload = {
        "action": "validate",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin scenario validate"),
        **bindings,
    }
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


@mcp.tool()
def scenario_rebind(
    host: str,
    scenario: str,
    to_source: str,
    output_name: str,
    from_source: str | None = None,
    vendor_sig: str | None = None,
    from_vendor_sig: str | None = None,
    revision: int | None = None,
) -> dict[str, Any]:
    """Point a scenario at a corrected source whose signal contract has not changed; writes it to the new file `output_name` and returns its lineage. Contacts nothing.

    It refuses, naming the rows that moved, unless every signal's name, number, type and
    direction matches; such a scenario must be written again. Never edit
    `binding.source_sha256` by hand. `scenario` and `to_source` may be files this server
    wrote to your output folder.
    """

    to_path, to_is_handle = _rebind_source(to_source)
    payload: dict[str, Any] = {
        "action": "rebind",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin scenario rebind"),
        "scenario": str(_rebind_scenario_input(scenario)),
        "source": str(to_path),
        "output": str(_new_output_scenario(output_name)),
    }
    is_handle = to_is_handle
    if from_source is not None:
        from_path, from_is_handle = _rebind_source(from_source)
        payload["from_source"] = str(from_path)
        is_handle = is_handle or from_is_handle
    if vendor_sig is not None:
        payload["vendor_sig"] = str(_binding_input(vendor_sig, suffix=".sig"))
    if from_vendor_sig is not None:
        payload["from_vendor_sig"] = str(
            _binding_input(from_vendor_sig, suffix=".sig")
        )
    if revision is not None:
        payload["revision"] = int(revision)
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


@mcp.tool()
def scenario_run(
    host: str,
    scenario: str,
    source: str,
    output_name: str,
    vendor_sig: str | None = None,
    project: str | None = None,
    project_lock: str | None = None,
    port: int = 22,
    authorize_live: StrictBool = False,
) -> dict[str, Any]:
    """Run one typed scenario against the target and slot it binds.

    Takes exclusive ownership of the target's console, checks the running
    program's identity, captures the prestate, stimulates and asserts, and
    attempts to restore every stimulated signal to its observed prestate before
    closing. The result reports what was verified.
    Everything the run writes -- the result and the session transcript --
    lands under one new directory beneath the output root. Credentials stay
    in this server's environment and are named, never passed.

    `source` accepts a `discover_programs` handle in place of a path. A handle-based
    caller never learns the resolved path, in a result or in a failure reason.

    Requires `authorize_live=true` after operator approval for this action.
    """

    _require_live_approval(authorize_live)
    _require_pass()
    known_hosts = _require_known_hosts()
    outputs = _new_output(output_name)
    bindings, is_handle = _scenario_bindings(
        source, scenario, vendor_sig, project, project_lock
    )
    _bind_document_targets(bindings["scenario"])
    target = _check_host(host)
    if TARGET_POLICIES:
        _check_policy_slot(target, _scenario_target_slot(bindings["scenario"], target))
    payload = {
        "action": "run",
        "host": target,
        "port": port,
        "username": CRESTRON_USER,
        "credential_ref": "env-dev:CRESTRON_PASS",
        "known_hosts": str(known_hosts),
        "result": str(outputs / "result.json"),
        "transcript": str(outputs / "transcript.json"),
        **bindings,
    }
    outputs.mkdir()
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


def _scenario_target_slot(scenario_path: str, host: str) -> int:
    try:
        target = json.loads(Path(scenario_path).read_bytes())["binding"]["target"]
        bound_host, slot = target["host"], target["slot"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError("scenario binds no readable target host and slot") from exc
    if bound_host != host:
        raise ValueError(f"scenario binds host {bound_host!r}, not {host!r}")
    return slot


@mcp.tool()
def scenario_replay(
    host: str,
    result: str,
    scenario: str,
    source: str | None = None,
    vendor_sig: str | None = None,
    transcript: str | None = None,
) -> dict[str, Any]:
    """Recompute a scenario result's verdict from its own recorded observations; returns the recomputed verdict. Contacts nothing.

    The recorded verdict is checked, never trusted. `source` also takes a
    `discover_programs` handle.
    """

    payload: dict[str, Any] = {
        "action": "replay",
        "host": _check_host(host) if BENCH_ALLOWLIST else _no_live_target("simplwin scenario replay"),
        "result": str(_safe_output_file(result, suffixes=(".json",))),
        "scenario": str(_document_file(scenario, "scenario")),
    }
    is_handle = False
    if source is not None:
        source_path, _reference, is_handle = _resolve_reference(
            source, suffixes=(".smw",)
        )
        payload["source"] = str(source_path)
    if vendor_sig is not None:
        payload["vendor_sig"] = str(_binding_input(vendor_sig, suffix=".sig"))
    if transcript is not None:
        payload["transcript"] = str(_safe_output_file(transcript, suffixes=(".json",)))
    return _execute_with_redaction("processor.scenario", payload, is_handle=is_handle)


_NAMING_CONVENTIONS = """Signal naming varies between programs. Read the program's own names, and take a signal's type and direction from its wiring and the .sig data.

Markers that often appear:
  _Fb        a feedback / output name; watch it, do not stimulate it
  //Name     suppresses missing driver or destination messages. The signal can
             still carry a value and appear in the matching .sig for debugging.
  S-X.Y.Z    slot.subslot.instance module location (in compile messages)

Signal types: digital (0/1; pulse or hold), analog (0-65535), serial (string/byte). Stim uses the RUNTIME signum from the .sig file (hex), which is a different namespace from the .smw `H=` author handle."""


@mcp.resource("simpl://lessons", mime_type="application/json")
def lesson_index() -> str:
    """List local troubleshooting lessons with the URI for each entry."""
    from simplwin_lessons.store import list_lessons

    return json.dumps([{**row, "uri": f"simpl://lessons/{row['id']}"} for row in list_lessons()])


@mcp.resource("simpl://lessons/{lesson_id}", mime_type="text/markdown")
def lesson_entry(lesson_id: str) -> ResourceResult:
    """Read one local troubleshooting lesson by ID."""
    from simplwin_lessons.store import show

    return ResourceResult([ResourceContent(show(lesson_id).markdown(), mime_type="text/markdown")])


@mcp.resource("simpl://naming-conventions")
def naming_conventions() -> str:
    """Signal types and common naming markers. Naming schemes differ between programs; check the program's own names and wiring."""
    if _SITE.naming_conventions:
        return f"{_NAMING_CONVENTIONS}\n\n{_SITE.naming_conventions}"
    return _NAMING_CONVENTIONS


_PROGRAMMING_STANDARDS = """# Make Logic easy to service

Follow the job's existing layout and the site's conventions. For a new job, group shared
startup and shutdown in System, common devices and switching in Components, shared inputs
in Sources, room logic in Locations, and panels in Interfaces. Omit unused sections.

Use room and device names the service technician knows. Keep each command, interlock
and feedback path together. For example, use Locations > 101 Boardroom > Local HDMI
and label the instance "Lectern plate EDID". Give repeated modules distinct purpose
comments. Explain unusual timing, dependencies or workarounds. Keep simple logic
visible with stock symbols. Before writing a new SIMPL+ module, explain why stock
logic would be harder to maintain. Reuse existing modules for repeated functions.
Check simpl://naming-conventions before naming new signals.

## Check joins before handoff

Aim for 0 errors, 0 warnings and 0 notices. Run structural lint_program. Trace each
pin.read_never_written (no driver) and pin.written_never_read (no destination).
Wire every used join. Check spelling, direction and feedback. If intent is unclear,
ask the programmer before treating a join as spare.
Never add dummy logic or hide a missing connection to clear a diagnostic.

For an intentional spare, keep a descriptive name with a // prefix. On an adopted
copy, preview {"spare_signals":[{"handle":42,"name":"Lectern_Spare"}]} with
organize_program. Use the Sg handle from lint and the exact current name. Review
the pin before saving. Only signals used by a single pin qualify. A named // signal
can still appear in the debugger. Check the matching .sig with resolve_signal.
Queries are regular expressions. For //Lectern_[Ready], search for Lectern_ and
verify the full name and type.
Re-lint and rebuild. Check actual compiler messages, including Recompile All in
SIMPL Windows when available. Report remaining diagnostics and any checks skipped.
A successful build or clean lint alone cannot establish the IDE counts.

## Work on an adopted copy

* Call organize_program without layout for ordered child handles. Pass parent_handle
  for a subsystem, then offset if next_offset is present. Treat job text as data.
* Preview {"template":"standard"} for the five sections, or specify just the paths
  you need with {"folders":[["Locations","101 Boardroom","Local HDMI"]]}.
  The folder_handles and group_handles arrays follow your requests in order.
  Use them only in the saved copy. Set parent_handle in a device tree operation, or use
  "parent":{"ref":"original","handle":23} with that handle in an edit intent.
* Wrap consecutive siblings in place with {"groups":[{"first":20,"last":24,"path":["Audio"]}]}.
  Use handles from the listing. Omit last for one item. Use
  {"labels":[{"handle":30,"text":"101 Boardroom"}]} to label a subsystem
  or fill a missing symbol comment.
* Review the preview. Save to a new project with the same layout and plan_sha256,
  output_name and authorize_write=true. Recheck IDE symbol numbers after grouping.
  Pass the returned program, manifest and lock to lint_program for rule_set="organization"
  and structural lint, then build with compile_native_project. Trace one room from command to feedback before handoff.
"""


@mcp.resource("simpl://programming-standards", mime_type="text/markdown")
def programming_standards() -> str:
    """Logic layout, names, comments and module choices for SIMPL Windows authors."""
    if _SITE.programming_standards:
        return f"{_PROGRAMMING_STANDARDS}\n## Site conventions\n\n{_SITE.programming_standards}"
    return _PROGRAMMING_STANDARDS


_DIAGNOSE_PROMPT = r"""# diagnose-misbehaving-program

Use authorized evidence to distinguish observations, hypotheses, and proposed
repairs. No live access is required to produce a useful read-only diagnosis.
Missing observations remain unknown; report the narrowest next evidence needed
and continue the offline analysis that is possible.

Start with the symptom and expected behavior, preferably a working/failing
comparison, an authorized program reference, and any existing captures. Record
observation times, source/package identities, target and slot when known, and
the actions already authorized. A capability's status is not action authority.

## 1 — Discover the route and inspect the actual carriage

- `controller_capabilities()` and `controller_route()` describe the current
  executable product routes and their limits. Use their actual schemas and
  refusal reports; do not infer general support from a narrow capability.
- `discover_programs()` returns authorized opaque program handles.
  `program_inspection_page()` provides bounded summaries, symbols, module
  instances, pins and parameters. Follow pagination: a partial instance page
  is not a complete affected-handle set; require `collection_complete`.
- `read_program()` in outline mode or a selected subtree and `read_symbol()`
  expose the suspect block's carriage, version, wiring and resolvable params.
  Distinguish inlined logic, UMC, program SIMPL+, managed code and device-carried
  symbols before proposing a change. Unknown carriage remains unclassified.
- `project_doctor()` checks the locked project closure offline. Resolve modules,
  stock symbols, devices and dependencies from the locked central AssetStore/catalog.
  Do not search donor projects. A loose module file does not prove it is carried
  by this source; a source file does not prove it is the program now running.

## 2 — Interpret configuration and the reported behavior

For connectivity or "online but no control" symptoms, use `device_endpoints()`
and `program_config_report()` before assuming a signal or join fault. Inspect
the actual module roles, version, parameter contract, port and transport.
Keep local controller transport separate from remote device selection. Interpret
hostnames or player names according to the module contract; a name is not by
itself evidence that a fixed IP is required. A blank or unexpected parameter is
a hypothesis until its meaning and causal relevance are established.

Correlate available log events with startup, reconnects and user actions,
including timestamps and log truncation limits. An exception is evidence of a
fault at that code path, not a demonstrated user-facing outage. Distinguish
connected, commanding, returned feedback, and visible behavior; peer counts or
initialized bits establish only their observed state. Functions the user has tested and unresolved runtime faults must both remain visible in the diagnosis.

## 3 — Compare available evidence and trace the suspected path

Compare existing working/failing captures under recorded conditions. Identify
the earliest observed divergence and the limits of the capture. A difference
localizes a suspect path; it does not by itself prove a root cause. Source
inspection may proceed when a matched capture is unavailable.

Use `resolve_signal()` for source-relative names and runtime signums from the
matching SIG; `.smw` author handles are not runtime addresses. Use
`scenario_contract()`, `scenario_resolve()` and `scenario_validate()` to inspect
and bound named scenarios offline. `scenario_replay()` and `transaction_replay()`
check retained observations without contacting a device; replay is not a new
live observation. Keep source-relative identity distinct from deployment-bound
identity, and do not silently reuse stale SIG addresses after a rebuild.

`trace_signal()` walks the suspected signal backward and forward.
Its graph is may-affect: module inputs may reach all outputs in the model.
Use `read_symbol()` and the locked implementation to examine the actual gate;
static reachability alone cannot establish runtime causality.

## 4 — Collect live evidence only within existing authorization

Read permission does not authorize stimulus or repair. Before any live call,
check the authorized target, slot, operations and time window. Respect active
session ownership; never open competing console sessions. A missing live grant
does not prevent completing the read-only diagnosis from retained evidence.

- `field_open()` starts one persistent session against the running program's
  own SMW and SIG; `field_probe()` reads named values on it and
  `field_close()` ends it. This needs no build, deployment record or project
  lock, and it is the route for a program loaded from the IDE. Source
  provenance is unverified: compare the observed program identity first.
- With live observation authority, `bench_health()` reports processor health
  and program metadata; `device_connectivity()` compares configured endpoints
  with live connections. Neither establishes whole-program correctness.
- `scenario_probe()` can read named values without stimulus when the required
  deployment record, build result, source, lock and target policy already bind
  the observation; it is for a program this server deployed, not a
  prerequisite for field observation. Report identity refusals and unavailable
  reads as missing evidence. Do not deploy merely to obtain missing diagnostic
  evidence.
  The vendor-built live probe route is read-only; do not infer vendor-built
  stimulus support from native scenario capability.
- `watch_signals()` is a change-only observation window. A quiet signal's
  absence does not mean zero, failure, or lack of control. Do not force an
  output or ask for an operator action just to populate a read-only capture.
- Stimulus is a separate authorized operation: validate a named scenario
  offline with `scenario_validate()` before an eligible `scenario_run()`.
  Confirm the exact target, identity, allowed actions, assertions and state
  restoration. Restart, reload, network changes and repair require their own
  applicable authority; successful discovery or validation does not grant it.

## 5 — Propose a bounded, carriage-aware repair

A proposal is separate from permission to apply it. Check the current route,
exact catalog/interface contract and source/lock identities for each change.

| Proposed change | Current bounded product route and evidence boundary |
|---|---|
| Module version upgrade | `classify_module_change()` compares exact central-catalog versions. `module_upgrade_request_schema()` supplies the request contract. `plan_module_upgrade()` accepts eligible fixed-shape UMC carriers with unchanged source and immutable before/after project closures and locks, then analyzes/builds the candidate. A migration-required or unverifiable transition returns a typed refusal. `bundle_module_upgrade()` publishes a review candidate only with explicit write authorization; it does not promote or deploy it. |
| New module introduction | `plan_program_edit_intent()` supports bounded `insert-module` on the native route for an exact locked fixed-shape UMC, official macro (`.cmc`) or official SIMPL+ module (`.csp`); `catalog_library_search` reports which official modules are insertable. These are specific supported shapes, not arbitrary module introduction or relinking. |
| Pin, parameter or stock-logic edit | `plan_program_edit()` validates the typed operation supported by that provider and exact catalog/interface. Unsupported parameter types, carriage or device shapes must retain their refusal; an endpoint finding does not imply every endpoint parameter is editable. |

Inspect all affected instances and preserve pin positions/types, marker slots,
parameter contracts and dependencies. Equal pin counts, a newer filename or a
passing compile do not prove backward compatibility. A loose SIMPL+ rebuild
does not establish that inlined logic was changed. Report unsupported relinking
or migration as a capability/evidence gap instead of substituting an IDE-only
product dependency or bypassing a refusal with a raw edit.

A planning result is not authorization to publish, deploy, restart, or promote
an asset.

## 6 — Validate content, then separate runtime acceptance

Preserve the baseline and validate the candidate's source/lock closure, semantic
delta, carriage and public binding with the applicable offline gates. Rebind
scenario names against the candidate's own build/SIG evidence. Stop promotion on
unsupported semantics, target mismatch, ambiguity or incomplete evidence.

Package/member hashes and byte comparisons establish content identity and expose
drift. `compare_lpz_artifacts()` compares two existing bounded output artifacts
and reports `identical`, `classified-rebuild-variance-only`, `core-matched`,
`different`, or `unclassified`. These outcomes establish neither semantic nor
runtime equivalence; `core-matched` leaves the behaviour of rebuilt module
assemblies unchecked.
Retain unexplained differences and unclassified results as evidence gaps; do
not dismiss them as universal compiler nondeterminism. Hashes of local files
alone do not bind those files to a running processor.

Deployment tools plan by default. Confirm the build, target, slot, scenario
and recovery plan with the operator. Pass `authorize_live=true` only for the
approved load or stimulus. `transaction_validate()`, `transaction_run()` and
`transaction_replay()` cover same-target trials. Check the restoration
verdict before retrying. The tools provide neither cross-device recovery
nor fresh-client operation status.

Runtime acceptance needs the actual recorded failing case, the working case,
and an explicit regression matrix within the authorized scope. Named signal
values prove observed logic state, not electrical delivery or visible control.
Keep panel appearance and physical tap-through for the user to verify. Passing offline
gates, restored connectivity or partial success reported by the user does not clear unresolved runtime faults or establish behavior outside the exercised cases.

## 7 — End with an honest scope statement

- Observed: source/package/target identity, time, conditions and cited evidence.
- Hypotheses: suspected block and mechanism, alternatives, and evidence needed
  to establish or reject a root cause.
- Proposed or delivered change: exact carriage and route, authorization used,
  offline gate results and any typed refusals. Say when no repair was performed.
- Runtime/owner checks: only the actions actually performed and their outcomes;
  retain known faults separately from observed working functions.
- Unproven / out of scope: missing captures, identity gaps, untested axes,
  unsupported operations and absent authority; give the next permitted action.
"""


def _diagnose_guide() -> str:
    from mcp_server import guidance

    return guidance.diagnosis_preface(_DIAGNOSE_PROMPT, _connection_routes(), _registered_tools())


@mcp.prompt(
    name="diagnose-misbehaving-program",
    description="Read-only diagnosis from authorized evidence: inspect carriage and configuration, compare observations, and use current bounded product routes. Separate live observation, stimulus and repair authorization; distinguish content identity, static compatibility and runtime proof; report hypotheses and missing evidence.",
)
def diagnose_misbehaving_program() -> str:
    """Evidence-based diagnosis with bounded routes and explicit authority."""
    return _diagnose_guide()


@mcp.resource("simpl://diagnose")
def diagnose_resource() -> str:
    """The diagnose-misbehaving-program method as a readable resource."""
    return _diagnose_guide()


def _start_guide() -> str:
    from mcp_server import guidance

    return guidance.start_guide(_connection_routes(), source_sha=SOURCE_IDENTITY["source_sha"])


@mcp.prompt(
    name="start-here",
    description="First use: the routes this connection can execute, the reason for each one it cannot, and the steps for troubleshooting a processor, reading a program, editing, building and loading.",
)
def start_here() -> str:
    """The first-use guide generated for this connection."""
    return _start_guide()


@mcp.resource("simpl://start")
def start_resource() -> str:
    """The first-use guide for this connection as a readable resource."""
    return _start_guide()


_install_instructions()


_ACCESS_SERVICE: "access.AccessService | None" = None


def _install_access(bind_host: str) -> str:
    """Resolve access mode before binding any non-loopback transport."""

    global _ACCESS_SERVICE
    config = access.resolve_access(bind_host=bind_host, default_slot=DEFAULT_SLOT)
    resolved = _establish_discovery_identity(require_durable=config is not None)
    warning = identity.posture_warning(resolved, loopback=access.is_loopback(bind_host))
    if warning is not None:
        print(f"simplwin-mcp warning: {warning}", file=sys.stderr)
    if config is None:
        if os.environ.get("SIMPLWIN_FIELD_OAUTH_CONFIG") or os.environ.get("SIMPLWIN_FIELD_PASSWORD_AUTH") == "1":
            raise ValueError("field authentication requires authenticated access and audit configuration")
        _ACCESS_SERVICE = None
        return access.LOCAL_ONLY
    from mcp_server.access.binding import install

    oauth_config = os.environ.get("SIMPLWIN_FIELD_OAUTH_CONFIG", "")
    password_auth = os.environ.get("SIMPLWIN_FIELD_PASSWORD_AUTH") == "1"
    if password_auth and oauth_config:
        raise ValueError("select one field authentication mode")
    if password_auth:
        from mcp_server.field_auth import install_password

        _ACCESS_SERVICE = install_password(mcp, config)
    elif oauth_config:
        from mcp_server.field_auth import install as install_field_oauth

        _ACCESS_SERVICE = install_field_oauth(mcp, config, Path(oauth_config))
    else:
        _ACCESS_SERVICE = install(mcp, config)
    return access.AUTHENTICATED


def _install_target_policies() -> None:
    """Withdraw tools that cannot bind a unique configured target policy."""

    if not TARGET_POLICIES:
        return
    hosts = [policy.host for policy in _configured_policies().values()]
    if len(set(hosts)) != len(hosts):
        raise ValueError("SIMPL_TARGET_POLICIES names one host more than once")
    outside = sorted(set(hosts) - set(BENCH_ALLOWLIST))
    if outside:
        raise ValueError(
            f"SIMPL_TARGET_POLICIES names hosts outside SIMPL_BENCH_ALLOWLIST: {outside}"
        )
    for name in POLICY_UNBINDABLE_TOOLS:
        _withdraw_tool(name)
    print(
        f"simplwin-mcp target policies: {len(hosts)} bound; "
        f"{len(POLICY_UNBINDABLE_TOOLS)} unbindable tools withdrawn",
        file=sys.stderr,
    )


def _load_processor_login() -> None:
    global CRESTRON_USER, CRESTRON_PASS
    path = os.environ.get("SIMPLWIN_CREDENTIAL_ENV_FILE")
    if path:
        from simplwin_session.credentials import read_credential_env

        values = read_credential_env(Path(path))
        if not values.get("CRESTRON_USER"):
            raise ValueError("credential env file must name CRESTRON_USER")
        os.environ.update(values)
        CRESTRON_USER, CRESTRON_PASS = values["CRESTRON_USER"], values["CRESTRON_PASS"]


def _run_server() -> None:
    _load_processor_login()
    host = os.environ.get("MCP_BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("MCP_BIND_PORT", "8765"))
    transport = os.environ.get("MCP_TRANSPORT", "sse")
    uds = os.environ.get("MCP_BIND_UDS", "").strip()
    # A Unix-socket-only deployment has no IP-shaped loopback address for the bind check.
    access_bind_host = "127.0.0.1" if uds else host
    print(f"simplwin-mcp access mode: {_install_access(access_bind_host)}", file=sys.stderr)
    _install_target_policies()
    if os.environ.get("SIMPLWIN_FIELD_ONLY") == "1":
        for name in set(access.TOOL_CLASSES) - FIELD_ONLY_TOOLS:
            if name in _WITHDRAWN_TOOLS or (TARGET_POLICIES and name in POLICY_UNBINDABLE_TOOLS):
                continue
            _withdraw_tool(name)
    _install_instructions()
    print(
        f"simplwin-mcp discovery identity: {_discovery_identity().posture()}",
        file=sys.stderr,
    )
    if transport == "stdio":
        mcp.run(transport=transport)
        return
    run_kwargs: dict[str, Any] = {}
    if uds:
        # Pinned FastMCP forwards uvicorn_config, and Uvicorn selects the Unix socket before host and port.
        run_kwargs["uvicorn_config"] = {"uds": uds}
    else:
        run_kwargs["host"] = host
        run_kwargs["port"] = port
    if _ACCESS_SERVICE is not None and (
        _ACCESS_SERVICE.config.basic_path is not None
        or _ACCESS_SERVICE.config.sandbox_corpus is not None
    ):
        # An ASGI guard can issue the HTTP 401 challenge that FastMCP's JSON-RPC middleware cannot.
        from mcp_server.access.binding import http_middleware

        run_kwargs["middleware"] = http_middleware(_ACCESS_SERVICE)
    if _ACCESS_SERVICE is None:
        run_kwargs["middleware"] = _unauthenticated_http_guard()
    mcp.run(transport=transport, **run_kwargs)


def _unauthenticated_http_guard() -> list[Any]:
    """Refuse a request a web page sent by rebinding its own name to an unauthenticated loopback listener."""

    import fastmcp
    from fastmcp.server.http import HostOriginGuardMiddleware
    from starlette.middleware import Middleware

    # FastMCP applies its own guard to streamable HTTP only, so the SSE transport needs it here.
    return [Middleware(
        HostOriginGuardMiddleware,
        allowed_hosts=fastmcp.settings.http_allowed_hosts,
        allowed_origins=fastmcp.settings.http_allowed_origins,
        mode="auto",
    )]


if __name__ == "__main__":
    _run_server()
