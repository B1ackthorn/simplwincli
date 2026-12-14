"""The FastMCP seam that carries an `AccessService` decision into the server."""

from __future__ import annotations

from typing import Any, Sequence

from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.tools import Tool, ToolResult
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.responses import Response

from . import context as access_context, errors
from .grant import READ
from .errors import AccessDenied
from .service import AccessConfig, AccessService, Credential, credential_from_headers
from mcp_server.diagnostics import label, result_summary

#: FastMCP excludes authorization and host from its default header set.
_CREDENTIAL_HEADERS = frozenset({"authorization", "host"})

_TOOL_CALL_METHOD = "tools/call"


class AccessRefused(ToolError):
    """Deliberately unmasked: reason codes name a policy dimension, never a path, program or credential."""

    def __init__(self, reason: str, policy: str = "") -> None:
        super().__init__(f"access denied: {reason} -- {policy}" if policy else f"access denied: {reason}")
        self.reason = reason


def read_credential() -> tuple[Credential | None, str]:
    """The client label is audit-only: `X-Forwarded-For` is forgeable and never decides anything."""

    headers = get_http_headers(include=set(_CREDENTIAL_HEADERS))
    client = headers.get("x-forwarded-for", "") or headers.get("host", "")
    return credential_from_headers(headers), client


class AccessGuard(Middleware):
    def __init__(self, service: AccessService) -> None:
        self.service = service

    async def on_request(self, context: MiddlewareContext, call_next) -> Any:
        """Admission only; `on_call_tool` and `on_list_tools` authorize and audit their own methods."""

        credential, client = read_credential()
        method = str(context.method or "")
        try:
            principal = self.service.authenticate(credential)
        except AccessDenied as denied:
            self.service.record_authentication_failure(
                denied,
                request={"tool": None, "method": method, "client": client},
            )
            raise AccessRefused(denied.reason) from None
        if method == "resources/read":
            uri = str(getattr(context.message, "uri", ""))
            reason = None
            if not principal.grant.permits_operation(READ):
                reason = errors.OPERATION_NOT_GRANTED
            elif uri not in ("simpl://start", "simpl://diagnose") and (
                principal is self.service.sandbox or not principal.grant.owner_wide_corpus
            ):
                reason = errors.CORPUS_NOT_GRANTED
            if reason:
                self.service.record(
                    principal, None, request={"tool": None, "method": method, "client": client},
                    outcome={"status": "refused", "reason": reason},
                )
                raise AccessRefused(reason)
        if method != _TOOL_CALL_METHOD:
            self.service.record(
                principal,
                None,
                request={"tool": None, "method": method, "client": client},
                outcome={"status": "authenticated", "reason": "ok"},
            )
        if method in ("resources/read", "prompts/get"):
            _, token = access_context.bind(principal)
            try:
                return await call_next(context)
            finally:
                access_context.unbind(token)
        return await call_next(context)

    async def on_call_tool(self, context: MiddlewareContext, call_next) -> ToolResult:
        name = getattr(context.message, "name", "") or ""
        arguments = getattr(context.message, "arguments", None) or {}
        credential, client = read_credential()
        result = None
        try:
            with self.service.request(credential, name, arguments, client=client) as bound:
                result = await call_next(context)
                summary = result_summary(result)
                if summary.get("success") is False or summary.get("verdict") in ("failed", "aborted"):
                    bound.outcome_summary = {
                        "status": "failed", "reason": summary.get("reason_code", "tool-reported-failure"),
                    }
                return result
        except errors.AuditIncomplete as failure:
            data = getattr(result, "structured_content", None)
            if not isinstance(data, dict):
                raise ToolError(str(failure)) from None
            return ToolResult(
                structured_content={**data, "success": False, "audit_error": str(failure)},
                is_error=True,
            )
        except AccessDenied as denied:
            raise AccessRefused(denied.reason, denied.policy) from None

    async def on_list_tools(
        self, context: MiddlewareContext, call_next
    ) -> Sequence[Tool]:
        tools = await call_next(context)
        credential, client = read_credential()
        try:
            principal = self.service.authenticate(credential)
        except AccessDenied as denied:
            # A listing delivered outside on_request has no established admission.
            self.service.record_authentication_failure(
                denied,
                request={"tool": None, "method": "tools/list", "client": client},
            )
            raise AccessRefused(denied.reason) from None
        visible = set(
            self.service.visible_tools(principal, [tool.name for tool in tools])
        )
        self.service.record(
            principal,
            None,
            request={
                "tool": None,
                "method": "tools/list",
                "client": client,
                "offered": len(visible),
                "registered": len(tools),
            },
            outcome={"status": "completed", "reason": "ok"},
        )
        return [tool for tool in tools if tool.name in visible]


def install(server: Any, config: AccessConfig) -> AccessService:
    service = AccessService(config)
    server.add_middleware(AccessGuard(service))
    return service


class BasicChallengeGuard:
    """ASGI guard: a missing or failed credential gets HTTP 401 before FastMCP dispatch; audits failures only."""

    def __init__(self, app: Any, *, service: AccessService, realm: str = "simplwin-mcp") -> None:
        self.app = app
        self.service = service
        self.realm = realm

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        raw_headers = scope.get("headers", [])
        headers = {
            key.decode("latin-1"): value.decode("latin-1") for key, value in raw_headers
        }
        client = headers.get("x-forwarded-for", "") or headers.get("host", "")
        # Reject duplicate Authorization headers so the ASGI guard and FastMCP cannot select different credentials.
        authorization_count = sum(
            1 for key, _ in raw_headers if key.decode("latin-1").lower() == "authorization"
        )
        if authorization_count > 1:
            credential = None
            denied_early = AccessDenied(
                errors.MALFORMED_CREDENTIAL, "more than one Authorization header was presented"
            )
        else:
            credential = credential_from_headers(headers)
            denied_early = None
        try:
            if denied_early is not None:
                raise denied_early
            self.service.authenticate(credential)
        except AccessDenied as denied:
            self.service.record_authentication_failure(
                denied,
                request={
                    "tool": None,
                    "method": scope.get("method", ""),
                    "client": client,
                    "http_request_id": label(headers.get("x-request-id")),
                    "user_agent": label(headers.get("user-agent")),
                    "client_label": label(headers.get("x-simplwin-client")),
                },
            )
            response = Response(
                status_code=401,
                headers={"WWW-Authenticate": f'Basic realm="{self.realm}"'},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def http_middleware(service: AccessService) -> list[ASGIMiddleware]:
    if service.config.basic_path is None and service.config.sandbox_corpus is None:
        return []
    return [ASGIMiddleware(BasicChallengeGuard, service=service)]
