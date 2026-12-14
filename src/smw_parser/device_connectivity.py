from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable

if __package__:
    from . import device_endpoints, parse_smw
else:  # Preserve direct imports when smw_parser/ is placed on sys.path.
    import device_endpoints
    import parse_smw


_IPV4_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


def parse_established_peers(netstat_text: str) -> set[str]:
    """Extract foreign IPv4 peers, including IPv4-mapped IPv6 addresses."""
    peers: set[str] = set()
    for ln in netstat_text.splitlines():
        if "ESTABLISHED" not in ln:
            continue
        parts = ln.split()
        if len(parts) < 2:
            continue
        foreign = parts[-2]                      # ... Local Foreign State
        m = _IPV4_RE.search(foreign.replace("::ffff:", ""))
        if not m:
            continue
        ip = m.group(0)
        if not ip.startswith("127."):
            peers.add(ip)
    return peers


def audit_connectivity(prog: "parse_smw.Program", smw_dir: str | Path,
                       netstat_text: str,
                       exclude_peers: set[str] | None = None) -> list[dict[str, Any]]:
    eps = device_endpoints.audit_endpoints(prog, smw_dir)
    peers = parse_established_peers(netstat_text)
    if exclude_peers:
        peers -= exclude_peers
    rows: list[dict[str, Any]] = []
    for e in eps:
        ip = e.get("ip")
        connected = bool(ip and ip in peers)
        status = e.get("status")
        if status == "invalid":
            verdict = f"MISCONFIGURED — {e.get('issue') or 'bad IP'}"
        elif connected:
            verdict = "CONNECTED" + (" (via hostname)" if status == "warn" else "")
        elif status in ("unresolved", "db_backed"):
            verdict = (f"UNKNOWN — config not readable here ({status}); "
                       f"confirm manually")
        elif status == "warn":
            verdict = (f"NOT CONNECTED — hostname {ip!r} not in live peers "
                       f"(DNS/DHCP unresolved, or device down)")
        else:
            verdict = (f"NOT CONNECTED — configured {ip}"
                       f"{':' + str(e['port']) if e.get('port') else ''} but no "
                       f"established TCP session (device down / unreachable / wrong port)")
        rows.append({**e, "tcp_connected": connected, "verdict": verdict})
    rows.sort(key=lambda r: (r["verdict"].startswith("CONNECTED"), r["device"]))
    return rows, sorted(peers)


def run(host: str, program_smw: str | Path,
        client_factory: Callable[[str], Any],
        exclude_peers: set[str] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Collect one netstat snapshot because the processor accepts one console session at a time."""
    prog = parse_smw.Program.load(program_smw)
    c = client_factory(host)
    try:
        netstat = c.run_command("netstat", timeout=12.0)
    finally:
        c.close()
    return audit_connectivity(prog, Path(program_smw).parent, netstat,
                              exclude_peers=exclude_peers)
