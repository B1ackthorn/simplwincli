from __future__ import annotations

import math
import time
from pathlib import Path

from .connection import SessionConnectionFailed
from .lease import TargetKey, acquire_lease
from .route import open_route_socket, route_for


def probe_banner(
    host: str,
    port: int = 22,
    *,
    timeout: float = 5,
    lease_dir: str | Path | None = None,
) -> dict:
    """One leased TCP connection, bounded reads, zero bytes sent, no retries."""
    _check(host, port, timeout)
    with acquire_lease(TargetKey(host, port), lease_dir=lease_dir, purpose="SSH banner-only probe"):
        return read_banner(host, port, timeout=timeout)


def _check(host: str, port: int, timeout: float) -> None:
    if not host or any(ord(char) < 33 for char in host):
        raise ValueError("host must be nonempty and contain no whitespace or controls")
    if not 1 <= port <= 65535 or not math.isfinite(timeout) or not 0 < timeout <= 60:
        raise ValueError("port must be 1..65535 and timeout must be greater than 0 and at most 60")


def read_banner(host: str, port: int = 22, *, timeout: float = 5) -> dict:
    """An existing owner can check the returning route without acquiring another lease or spending a login."""
    _check(host, port, timeout)
    target = TargetKey(host, port)
    route = route_for(host)
    report = {
        "target": str(target),
        "route": route.describe(),
        "tcp_connected": False,
        "ssh_banner_received": False,
        "authenticated": False,
        "authentication_attempts": 0,
        "bytes_sent": 0,
        "banner": None,
    }
    deadline = time.monotonic() + timeout
    try:
        connection = open_route_socket(host, port, timeout=timeout, route=route)
    except SessionConnectionFailed as exc:
        report["reason"] = "timeout" if isinstance(exc.__cause__, TimeoutError) else "transport_error"
        report["detail"] = str(exc)
        return report
    try:
        with connection:
            report["tcp_connected"] = True
            line = bytearray()
            for _ in range(4096):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("banner deadline expired")
                connection.settimeout(remaining)
                data = connection.recv(1)
                if not data:
                    report["reason"] = "closed_before_banner"
                    break
                line.extend(data)
                if data != b"\n":
                    continue
                if line.startswith(b"SSH-"):
                    banner = bytes(line).rstrip(b"\r\n")
                    valid = (
                        len(line) <= 255
                        and banner.startswith((b"SSH-2.0-", b"SSH-1.99-"))
                        and len(banner.split(b"-", 2)[-1]) > 0
                        and all(32 <= byte < 127 for byte in banner)
                    )
                    if valid:
                        report["banner"] = banner.decode("ascii")
                        report["ssh_banner_received"] = True
                    else:
                        report["reason"] = "invalid_ssh_banner"
                    break
                line.clear()
            else:
                report["reason"] = "banner_byte_limit"
    except TimeoutError:
        report["reason"] = "timeout"
    except OSError:
        report["reason"] = "transport_error"
    return report


def read_host_key(
    host: str,
    port: int = 22,
    *,
    timeout: float = 10,
    pinned: str | Path | None = None,
    pinned_as: str | None = None,
    lease_dir: str | Path | None = None,
) -> dict:
    """Read the key after key exchange and before authentication."""

    _check(host, port, timeout)
    import base64
    import hashlib

    import paramiko

    route = route_for(host)
    pin_name = route.known_hosts_name(host, port)
    report: dict = {
        "target": str(TargetKey(host, port)),
        "route": route.describe(),
        "authenticated": False,
        "authentication_attempts": 0,
    }
    with acquire_lease(TargetKey(host, port), lease_dir=lease_dir, purpose="SSH host-key read"):
        sock = open_route_socket(host, port, timeout=timeout, route=route)
        transport = paramiko.Transport(sock)
        try:
            transport.banner_timeout = timeout
            transport.start_client(timeout=timeout)
            key = transport.get_remote_server_key()
        finally:
            transport.close()
            sock.close()
    blob = key.asbytes()
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    report.update(
        key_type=key.get_name(),
        fingerprint=fingerprint,
        known_hosts_line=f"{pin_name} {key.get_name()} {key.get_base64()}",
    )
    if pinned is not None:
        keys = paramiko.HostKeys(str(pinned))
        entry = (keys.lookup(pinned_as or pin_name) or {}).get(key.get_name())
        report["pinned_as"] = pinned_as or pin_name
        report["pinned_key_found"] = entry is not None
        report["matches_pinned"] = entry is not None and entry.asbytes() == blob
    return report
