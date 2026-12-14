from __future__ import annotations

import os
import contextvars
import re
import socket
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from typing import Any

from .connection import SessionConnectionFailed

ROUTES_ENV_VAR = "SIMPLWIN_TARGET_ROUTES"
NODE_PLACEHOLDER_PASSWORD = "x"
MAX_ROUTE_TEXT_BYTES = 64 * 1024
MAX_ROUTES = 256

_ROUTE_RE = re.compile(
    r"^socks5://(?P<node>[A-Za-z0-9][A-Za-z0-9._-]{0,127})@"
    r"(?P<proxy_host>[A-Za-z0-9.:-]{1,253}):(?P<proxy_port>\d{1,5})"
    r"(?:/(?P<target_host>[A-Za-z0-9][A-Za-z0-9.:%_-]{0,254}))?$"
)
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:%_-]{0,254}$")

_REPLY_CODES = {
    0x01: "general_failure",
    0x02: "not_allowed",
    0x03: "network_unreachable",
    0x04: "host_unreachable",
    0x05: "connection_refused",
    0x06: "ttl_expired",
    0x07: "command_not_supported",
    0x08: "address_type_not_supported",
}


class RouteError(ValueError):
    """The route table is malformed; nothing is dialled."""


def remote_route():
    from simplwin_controller.site_profile import SiteProfileError, load_site_profile

    try:
        return load_site_profile().remote_route
    except SiteProfileError as exc:
        raise RouteError(f"site profile: {exc}") from exc


@dataclass(frozen=True)
class Route:
    kind: str
    node: str | None = None
    proxy_host: str | None = None
    proxy_port: int | None = None
    target_host: str | None = None

    def describe(self) -> dict[str, Any]:
        if self.kind == "direct":
            return {"kind": "direct"}
        result = {
            "kind": self.kind,
            "node": self.node,
            "proxy": f"{self.proxy_host}:{self.proxy_port}",
        }
        if self.target_host is not None:
            result["destination"] = self.target_host
        return result

    def destination(self, host: str) -> str:
        return self.target_host or host

    def ssh_host(self, host: str) -> str:
        """The SSH trust name, scoped to a node and destination for routed hosts."""
        if self.kind == "direct":
            return host
        identity = f"{self.node}\0{self.destination(host).casefold()}"
        digest = sha256(identity.encode("ascii")).hexdigest()[:32]
        return f"{self.kind.removesuffix('-socks5')}-{self.node}-{digest}"

    def known_hosts_name(self, host: str, port: int = 22) -> str:
        name = self.ssh_host(host)
        return name if port == 22 else f"[{name}]:{port}"


DIRECT = Route("direct")
_BOUND_ROUTES: contextvars.ContextVar[dict[str, Route]] = contextvars.ContextVar("simplwin_routes", default={})


@contextmanager
def bind_route(host: str, route: Route):
    token = _BOUND_ROUTES.set({**_BOUND_ROUTES.get(), host: route})
    try:
        yield
    finally:
        _BOUND_ROUTES.reset(token)


def parse_routes(text: str | None) -> dict[str, Route]:
    if text is not None and (
        not isinstance(text, str) or len(text) > MAX_ROUTE_TEXT_BYTES
        or len(text.encode("utf-8")) > MAX_ROUTE_TEXT_BYTES
    ):
        raise RouteError(f"{ROUTES_ENV_VAR} exceeds the route table limit")
    routes: dict[str, Route] = {}
    destinations: set[tuple[str, str]] = set()
    kind = remote_route().kind if text and text.strip(" ,") else None
    for raw in (text or "").split(","):
        entry = raw.strip()
        if not entry:
            continue
        host, sep, spec = entry.partition("=")
        host = host.strip()
        if not sep or not _HOST_RE.fullmatch(host):
            raise RouteError(f"{ROUTES_ENV_VAR} has an invalid host selector; expected HOST=socks5://NODE@HOST:PORT")
        match = _ROUTE_RE.fullmatch(spec.strip())
        if match is None:
            raise RouteError(f"{ROUTES_ENV_VAR} route for {host} is not socks5://NODE@HOST:PORT")
        port = int(match.group("proxy_port"))
        if not 1 <= port <= 65535:
            raise RouteError(f"{ROUTES_ENV_VAR} proxy port for {host} is out of range")
        if host in routes:
            raise RouteError(f"{ROUTES_ENV_VAR} names {host} more than once")
        destination = (match.group("node"), (match.group("target_host") or host).casefold())
        if destination in destinations:
            raise RouteError(f"{ROUTES_ENV_VAR} names the same node and destination more than once")
        destinations.add(destination)
        if len(routes) >= MAX_ROUTES:
            raise RouteError(f"{ROUTES_ENV_VAR} exceeds the {MAX_ROUTES}-route limit")
        routes[host] = Route(
            kind, match.group("node"), match.group("proxy_host"), port,
            match.group("target_host"),
        )
    return routes


def has_legacy_alias(host: str, selected: Route) -> bool:
    configured = parse_routes(os.environ.get(ROUTES_ENV_VAR)).get(host)
    return configured is not None and configured.ssh_host(host) == selected.ssh_host(host)


def route_for(host: str, environ: dict[str, str] | None = None) -> Route:
    if environ is None and host in _BOUND_ROUTES.get():
        return _BOUND_ROUTES.get()[host]
    env = os.environ if environ is None else environ
    return parse_routes(env.get(ROUTES_ENV_VAR)).get(host, DIRECT)


def inspect_route(host: str, port: int = 22, *, expected_node: str | None = None) -> dict[str, Any]:
    if not isinstance(host, str) or not _HOST_RE.fullmatch(host):
        raise RouteError("host must be a bounded hostname or address")
    if type(port) is not int or not 1 <= port <= 65535:
        raise RouteError("port must be from 1 through 65535")
    if expected_node is not None and (
        not isinstance(expected_node, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", expected_node)
    ):
        raise RouteError("expected_node must be a bounded site node id")
    route = route_for(host)
    if expected_node is not None and (route.kind == "direct" or route.node != expected_node):
        raise RouteError("configured route does not select the requested site node")
    return {
        "schema_version": "simplwin.target-route/v1",
        "host": host,
        "port": port,
        "route": route.describe(),
        "destination": {"host": route.destination(host), "port": port},
        "known_hosts_name": route.known_hosts_name(host, port),
        "pin_scope": "host" if route.kind == "direct" else "node-and-destination",
        "claims": {"target_contacted": False, "host_key_verified": False, "authenticated": False},
    }


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise SessionConnectionFailed("SOCKS5 proxy closed the connection")
        data.extend(chunk)
    return bytes(data)


def _socks5_connect(sock: socket.socket, route: Route, host: str, port: int) -> None:
    sock.sendall(b"\x05\x01\x02")
    greeting = _recv_exact(sock, 2)
    if greeting != b"\x05\x02":
        raise SessionConnectionFailed("SOCKS5 proxy refused username routing")
    node = (route.node or "").encode("ascii")
    password = NODE_PLACEHOLDER_PASSWORD.encode("ascii")
    sock.sendall(bytes([0x01, len(node)]) + node + bytes([len(password)]) + password)
    if _recv_exact(sock, 2) != b"\x01\x00":
        raise SessionConnectionFailed(f"SOCKS5 proxy rejected node {route.node!r}")
    name = host.encode("ascii")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
    header = _recv_exact(sock, 4)
    if header[0] != 0x05:
        raise SessionConnectionFailed("SOCKS5 proxy sent an unexpected reply")
    if header[1] != 0x00:
        reason = _REPLY_CODES.get(header[1], f"0x{header[1]:02x}")
        raise SessionConnectionFailed(f"SOCKS5 proxy could not reach {host}:{port} ({reason})")
    atyp = header[3]
    if atyp == 0x01:
        _recv_exact(sock, 6)
    elif atyp == 0x03:
        _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
    elif atyp == 0x04:
        _recv_exact(sock, 18)
    else:
        raise SessionConnectionFailed("SOCKS5 proxy reply has an unknown address type")


def open_route_socket(
    host: str, port: int, *, timeout: float, route: Route | None = None
) -> socket.socket:
    chosen = route_for(host) if route is None else route
    if chosen.kind == "direct":
        try:
            return socket.create_connection((host, port), timeout=timeout)
        except OSError as exc:
            raise SessionConnectionFailed(f"TCP connect to {host}:{port} failed ({type(exc).__name__})") from exc
    try:
        sock = socket.create_connection((chosen.proxy_host, chosen.proxy_port), timeout=timeout)
    except OSError as exc:
        raise SessionConnectionFailed(
            f"SOCKS5 proxy {chosen.proxy_host}:{chosen.proxy_port} is unreachable"
        ) from exc
    try:
        sock.settimeout(timeout)
        _socks5_connect(sock, chosen, chosen.destination(host), port)
    except (OSError, SessionConnectionFailed) as exc:
        sock.close()
        if isinstance(exc, SessionConnectionFailed):
            raise
        raise SessionConnectionFailed(f"SOCKS5 negotiation failed ({type(exc).__name__})") from exc
    return sock
