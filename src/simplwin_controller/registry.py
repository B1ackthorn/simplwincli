from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Iterable, Mapping

from .contracts import discover_repo_root
from .errors import RegistryError
from .site_profile import SiteProfileError, load_site_profile

IDE_PROVIDER = "ide"
PRODUCT_PROVIDERS = frozenset({"portable", IDE_PROVIDER})


@dataclass(frozen=True)
class Capability:
    id: str
    description: str
    provider: str
    status: str
    risk_class: str
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class RouteDescription:
    capability_id: str
    provider: str
    status: str
    risk_class: str
    dispatch: str
    local_adapter: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "provider": self.provider,
            "status": self.status,
            "risk_class": self.risk_class,
            "dispatch": self.dispatch,
            "local_adapter": self.local_adapter,
            "reason": self.reason,
        }


class CapabilityRegistry:
    def __init__(
        self,
        repo_root: str | Path | None = None,
        *,
        profile: str = "product-native",
    ) -> None:
        if profile != "product-native":
            raise RegistryError("the product package supports only product-native")
        self.profile = profile
        self.repo_root = discover_repo_root(repo_root)
        path = self.repo_root / "simplwin_controller" / "data" / "product_registry.json"
        if not path.is_file():
            raise RegistryError("native product registry is unavailable")
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        try:
            raw = load_site_profile().localize(raw)
        except SiteProfileError as exc:
            raise RegistryError(f"site profile: {exc}") from exc
        if not isinstance(raw, dict) or raw.get("schema_version") != "simplwin.capability-registry/v1":
            raise RegistryError("unsupported capability registry")
        if raw.get("profile") != "product-native":
            raise RegistryError("registry is not physically marked product-native")
        capabilities = raw.get("capabilities")
        surfaces = raw.get("surfaces")
        if not isinstance(capabilities, list) or not isinstance(surfaces, list):
            raise RegistryError("registry capabilities/surfaces must be arrays")
        if any(
            isinstance(surface, Mapping) and surface.get("kind") == "worker-operation"
            for surface in surfaces
        ):
            raise RegistryError("product registry contains a worker operation")
        by_id: dict[str, Capability] = {}
        for item in capabilities:
            if not isinstance(item, Mapping):
                raise RegistryError("capability entry must be an object")
            capability_id = item.get("id")
            if not isinstance(capability_id, str) or not capability_id:
                raise RegistryError("capability id must be a non-empty string")
            if capability_id in by_id:
                raise RegistryError(f"duplicate capability id: {capability_id}")
            provider = item.get("provider")
            if provider not in PRODUCT_PROVIDERS:
                raise RegistryError(
                    f"product capability provider is not in {sorted(PRODUCT_PROVIDERS)}: "
                    f"{capability_id}"
                )
            if item.get("product_plane") != "native-product":
                raise RegistryError(
                    f"product capability is not product_plane=native-product: {capability_id}"
                )
            if item.get("status") not in {"verified", "partial", "blocked", "obsolete"}:
                raise RegistryError(f"unknown capability status: {capability_id}")
            by_id[capability_id] = Capability(
                capability_id,
                str(item.get("description", "")),
                str(provider),
                str(item.get("status")),
                str(item.get("risk_class", "")),
                item,
            )
        self.raw = raw
        self._by_id = by_id

    def get(self, capability_id: str) -> Capability:
        try:
            return self._by_id[capability_id]
        except KeyError as exc:
            raise RegistryError(f"unknown capability: {capability_id}") from exc

    def all(
        self, *, provider: str | None = None, status: str | None = None
    ) -> tuple[Capability, ...]:
        values: Iterable[Capability] = self._by_id.values()
        if provider is not None:
            values = (item for item in values if item.provider == provider)
        if status is not None:
            values = (item for item in values if item.status == status)
        return tuple(sorted(values, key=lambda item: item.id))
