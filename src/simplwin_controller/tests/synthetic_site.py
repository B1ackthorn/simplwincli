from __future__ import annotations

import json
from pathlib import Path

LABEL = "site"
ROUTE_KIND = f"{LABEL}-socks5"
CANONICAL_MCP_URL = "https://mcp.example.com/mcp"
MCP_AUTHORIZATION = "Bearer example-token"
EVIDENCE_NAMESPACE = "https://builds.example.com/product/"
REGISTRY_TERMS = {"HomeDriver": "SiteHome", "RemoteNode": "SiteNode"}
HOME_LAYOUT = {"driver": "SiteHome", "core": "SiteCore"}
REMOTE_ROUTE = {
    "label": LABEL, "module": "SiteTunnel", "library": "SiteSimpl",
    "dependency_prefixes": ["site", "bouncycastle"], "dependency_files": ["seed.dat"],
}

PROFILE = {
    "schema_version": "simplwin.site-profile/v1",
    "canonical_mcp_url": CANONICAL_MCP_URL,
    "mcp_authorization": MCP_AUTHORIZATION,
    "evidence_namespace": EVIDENCE_NAMESPACE,
    "remote_route": REMOTE_ROUTE,
    "registry_terms": REGISTRY_TERMS,
    "home_layout": HOME_LAYOUT,
}


def write_profile(directory: Path, name: str = "site-profile.json") -> Path:
    path = directory / name
    path.write_text(json.dumps(PROFILE), encoding="utf-8")
    return path
