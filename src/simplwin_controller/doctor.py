from __future__ import annotations

import argparse
from importlib import metadata
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Sequence

from simplwin_fsio import cli_help

from .release import source_identity

CANONICAL_MCP_URL = None  # the site profile supplies the operator's endpoint
PROTOCOL_VERSION = "2025-06-18"


class McpError(RuntimeError):
    pass


class McpHttpSession:
    def __init__(self, url: str, authorization: str | None, timeout: float) -> None:
        self.url = url
        self.authorization = authorization
        self.timeout = timeout
        self.session_id: str | None = None
        self.server_info: dict[str, Any] = {}
        self._next_id = 0

    def _post(self, body: dict[str, Any]) -> dict[str, Any] | None:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
        }
        if self.authorization:
            headers["Authorization"] = self.authorization
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        request = urllib.request.Request(
            self.url, data=json.dumps(body).encode(), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                self.session_id = response.headers.get("Mcp-Session-Id") or self.session_id
                raw = response.read().decode("utf-8", "replace")
                kind = response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            raise McpError(f"HTTP {exc.code} from {self.url}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise McpError(f"cannot reach {self.url}: {exc}") from exc
        if "id" not in body:
            return None
        if "text/event-stream" in kind:
            messages = [
                json.loads(line[5:].strip())
                for line in raw.splitlines()
                if line.startswith("data:") and line[5:].strip()
            ]
            replies = [m for m in messages if m.get("id") == body["id"]]
            if not replies:
                raise McpError(f"no reply to {body['method']}")
            reply = replies[-1]
        else:
            reply = json.loads(raw)
        if "error" in reply:
            raise McpError(f"{body['method']}: {reply['error'].get('message')}")
        return reply.get("result", {})

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        result = self._post(
            {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or {}}
        )
        return result or {}

    def initialize(self) -> dict[str, Any]:
        result = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "simplwin-doctor", "version": "1"},
            },
        )
        self.server_info = result.get("serverInfo", {})
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def tool_names(self) -> list[str]:
        names: list[str] = []
        cursor = None
        for _ in range(50):
            result = self.request("tools/list", {"cursor": cursor} if cursor else {})
            names += [tool["name"] for tool in result.get("tools", [])]
            cursor = result.get("nextCursor")
            if not cursor:
                return names
        raise McpError("tools/list did not terminate")

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        if result.get("isError"):
            text = " ".join(part.get("text", "") for part in result.get("content", []))
            raise McpError(f"{name} refused: {text.strip()}")
        structured = result.get("structuredContent")
        if isinstance(structured, dict):
            return structured.get("result", structured) if set(structured) == {"result"} else structured
        return json.loads(result["content"][0]["text"])


def mcp_status(
    url: str, authorization: str | None, timeout: float = 5.0
) -> dict[str, Any]:
    session = McpHttpSession(url, authorization, timeout)
    session.initialize()
    tools = session.tool_names()
    release: dict[str, Any] | None = None
    if "server_release_identity" in tools:
        release = session.call_tool("server_release_identity", {})
    return {
        "url": url,
        "server": session.server_info,
        "tool_count": len(tools),
        "source_sha": (release or {}).get("source_sha"),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simplwin doctor",
        description="report this CLI's source and check one MCP endpoint against it",
    )
    parser.add_argument("--mcp-url", default=CANONICAL_MCP_URL, help="default: the site profile's canonical_mcp_url")
    parser.add_argument(
        "--mcp-authorization",
        default=None,
        help="Authorization header value; empty for none (default: the site profile's mcp_authorization)",
    )
    parser.add_argument("--expect-tools", type=int, help="report a problem unless the MCP server offers this many tools")
    parser.add_argument("--local", action="store_true", help="check Python, the .NET SDK and the local installation store offline")
    parser.add_argument("--store", help=cli_help.STORE + "; with --local, defaults to setup's default")
    parser.add_argument("--timeout", type=float, default=5.0, help="seconds to wait for the MCP endpoint")
    parser.add_argument("--json", action="store_true", help=cli_help.JSON)
    return parser


def version_main(argv: Sequence[str] | None = None) -> int:
    identity = source_identity()
    if identity["origin"] != "release-stamp":
        try:
            identity["version"] = metadata.version("simplwincli")
        except metadata.PackageNotFoundError:
            pass
    print(json.dumps(identity, sort_keys=True))
    return 0


def doctor_main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.local:
        from pathlib import Path
        from simplwin_project.local_doctor import check_local
        from simplwin_project.setup import default_store

        return check_local(Path(args.store).expanduser() if args.store else default_store(), as_json=args.json)
    if args.store:
        parser.error("--store requires --local")
    cli = source_identity()
    report: dict[str, Any] = {"cli": cli, "mcp": None, "problems": []}
    url = args.mcp_url
    authorization = args.mcp_authorization
    if url is None or authorization is None:
        from .site_profile import SiteProfileError, load_site_profile

        try:
            profile = load_site_profile()
            if url is None:
                url = profile.canonical_mcp_url
            if authorization is None:
                authorization = profile.mcp_authorization
        except SiteProfileError as exc:
            report["problems"].append(f"site profile: {exc}")
    if url is None and not report["problems"]:
        report["problems"].append("no MCP endpoint: pass --mcp-url or name one in the site profile")
    if url is not None:
        try:
            report["mcp"] = mcp_status(url, authorization or None, args.timeout)
        except McpError as exc:
            report["problems"].append(f"mcp unhealthy: {exc}")
    mcp = report["mcp"]
    if mcp:
        if args.expect_tools is not None and mcp["tool_count"] != args.expect_tools:
            report["problems"].append(
                f"mcp tool count {mcp['tool_count']} != expected {args.expect_tools}"
            )
        if cli["source_sha"] and mcp["source_sha"] and mcp["source_sha"] != cli["source_sha"]:
            report["problems"].append(
                f"source differs: cli {cli['source_sha'][:12]} mcp {mcp['source_sha'][:12]}"
            )
    if cli.get("dirty"):
        report["problems"].append("cli runs from a dirty checkout")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        if cli["source_sha"]:
            print(f"cli   source {cli['source_sha'][:12]} ({cli['origin']})")
        else:
            try:
                installed = metadata.version("simplwincli")
            except metadata.PackageNotFoundError:
                installed = "unknown version"
            print(f"cli   simplwincli {installed}, installed without a source stamp")
        if mcp:
            msha = (mcp["source_sha"] or "not stamped")[:12]
            print(f"mcp   {mcp['url']}  tools {mcp['tool_count']}  source {msha}")
        for problem in report["problems"]:
            print(f"FAIL  {problem}", file=sys.stderr)
        if not report["problems"]:
            print("ok")
    return 1 if report["problems"] else 0
