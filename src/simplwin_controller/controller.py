from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .adapters import DEFAULT_ADAPTERS, PortableAdapter
from .contracts import discover_repo_root
from .errors import AdapterDependencyError, AdapterInputError, ControllerError, RegistryError
from .registry import CapabilityRegistry, RouteDescription


@dataclass(frozen=True)
class ControllerConfig:
    repo_root: str | Path | None = None
    live_host_allowlist: tuple[str, ...] = ()
    profile: str = "product-native"


@dataclass(frozen=True)
class ExecutionResult:
    capability_id: str
    provider: str
    success: bool
    result_kind: str
    route: str
    reason: str = ""
    data: Mapping[str, Any] = field(default_factory=dict)
    source_freshness: Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "capability_id": self.capability_id,
            "provider": self.provider,
            "success": self.success,
            "result_kind": self.result_kind,
            "route": self.route,
            "reason": self.reason,
            "data": deepcopy(dict(self.data)),
        }
        if self.source_freshness is not None:
            value["source_freshness"] = deepcopy(dict(self.source_freshness))
        return value


class SimplWinController:
    def __init__(
        self,
        config: ControllerConfig | None = None,
        *,
        transport: object | None = None,
        adapters: Mapping[str, PortableAdapter] | None = None,
    ) -> None:
        self.config = config or ControllerConfig()
        if self.config.profile != "product-native":
            raise ControllerError("product controller supports only product-native")
        if transport is not None:
            raise ControllerError("product controller cannot attach a maintainer transport")
        self.repo_root = discover_repo_root(self.config.repo_root)
        self.registry = CapabilityRegistry(self.repo_root)
        self.adapters: dict[str, PortableAdapter] = dict(DEFAULT_ADAPTERS)
        if adapters:
            self.adapters.update(adapters)

    @staticmethod
    def _route_class(capability: Any) -> str:
        explicit = capability.raw.get("route_class")
        if isinstance(explicit, str):
            return explicit
        if capability.id in {"suite.controller", "suite.capability_registry"}:
            return "control-plane"
        return ""

    def describe_route(self, capability_id: str) -> RouteDescription:
        capability = self.registry.get(capability_id)
        route_class = self._route_class(capability)
        local = capability_id in self.adapters or route_class == "control-plane"
        if capability.status in {"blocked", "obsolete"}:
            dispatch, reason = "unavailable", f"capability status is {capability.status}"
        elif route_class == "control-plane":
            dispatch, reason = "control-plane", str(capability.raw.get("route_note", ""))
        elif route_class == "mapped":
            mapped = str(capability.raw.get("mapped_capability", ""))
            dispatch, reason = "portable-equivalent", f"routed via portable capability {mapped}"
        elif local:
            dispatch, reason = "local-adapter", ""
        else:
            dispatch, reason = (
                "portable-cli",
                "invoke via the capability's own portable entry point "
                "(no in-process controller adapter is registered)",
            )
        return RouteDescription(
            capability.id,
            capability.provider,
            capability.status,
            capability.risk_class,
            dispatch,
            local,
            reason,
        )

    def list_capabilities(
        self, *, provider: str | None = None, status: str | None = None
    ) -> list[dict[str, Any]]:
        return [
            {
                "id": capability.id,
                "description": capability.description,
                **self.describe_route(capability.id).to_dict(),
            }
            for capability in self.registry.all(provider=provider, status=status)
        ]

    def execute(
        self,
        capability_id: str,
        payload: Mapping[str, Any],
        *,
        authorize_live: bool = False,
    ) -> ExecutionResult:
        try:
            capability = self.registry.get(capability_id)
        except RegistryError as exc:
            return ExecutionResult(
                capability_id, "unknown", False, "unknown_capability", "none", str(exc)
            )
        if capability.status in {"blocked", "obsolete"}:
            return ExecutionResult(
                capability_id,
                capability.provider,
                False,
                f"capability_{capability.status}",
                "unavailable",
                f"capability status is {capability.status}",
            )
        route_class = self._route_class(capability)
        if route_class == "control-plane":
            return self._execute_control_plane(capability_id)
        if route_class == "mapped":
            mapped = str(capability.raw.get("mapped_capability", ""))
            return ExecutionResult(
                capability_id,
                capability.provider,
                False,
                "portable_equivalent",
                "portable-equivalent",
                f"invoke the portable capability {mapped!r} instead",
                {"mapped_capability": mapped},
            )
        if capability.risk_class == "live-mutating" and not authorize_live:
            return ExecutionResult(
                capability_id,
                capability.provider,
                False,
                "authorization_required",
                "policy",
                "live-mutating capability requires explicit authorization",
            )
        if capability.risk_class.startswith("live-"):
            host = payload.get("host")
            allowlist = self.config.live_host_allowlist
            if not allowlist or host not in allowlist:
                return ExecutionResult(
                    capability_id,
                    capability.provider,
                    False,
                    "target_not_allowlisted",
                    "policy",
                    "live target policy permits no hosts"
                    if not allowlist
                    else f"host {host!r} is not allowlisted",
                )
        adapter = self.adapters.get(capability_id)
        if adapter is None:
            return ExecutionResult(
                capability_id,
                capability.provider,
                False,
                "adapter_unavailable",
                "local-adapter",
                "no portable controller adapter is registered",
            )
        try:
            outcome = adapter(payload)
        except AdapterInputError as exc:
            return ExecutionResult(
                capability_id,
                capability.provider,
                False,
                "invalid_input",
                "local-adapter",
                str(exc),
            )
        except AdapterDependencyError as exc:
            return ExecutionResult(
                capability_id,
                capability.provider,
                False,
                "dependency_failure",
                "local-adapter",
                str(exc),
            )
        except Exception as exc:
            return ExecutionResult(
                capability_id,
                capability.provider,
                False,
                "operation_failure",
                "local-adapter",
                f"{type(exc).__name__}: {str(exc)[:300]}",
            )
        return ExecutionResult(
            capability_id,
            capability.provider,
            outcome.success,
            outcome.result_kind,
            "local-adapter",
            outcome.reason,
            outcome.data,
            getattr(outcome, "source_freshness", None),
        )

    def _execute_control_plane(self, capability_id: str) -> ExecutionResult:
        control_plane = {
            capability.id
            for capability in self.registry.all()
            if self._route_class(capability) == "control-plane"
        }
        unbound = [
            capability.id
            for capability in self.registry.all(provider="portable", status="verified")
            if capability.id not in self.adapters and capability.id not in control_plane
        ]
        return ExecutionResult(
            capability_id,
            "portable",
            True,
            "success",
            "control-plane",
            data={
                "role": str(self.registry.get(capability_id).raw.get("route_note", "")),
                "registry_version": self.registry.raw.get("registry_version"),
                "registry_content_sha256": self.registry.raw.get("content_sha256"),
                "registry_profile": "product-native",
                "capabilities": len(self.registry.raw.get("capabilities", [])),
                "surfaces": len(self.registry.raw.get("surfaces", [])),
                "transport_configured": False,
                "portable_adapters": sorted(self.adapters),
                "unbound_portable_capabilities": unbound,
            },
        )
