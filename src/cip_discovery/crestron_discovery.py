#!/usr/bin/env python3
from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import re
import socket
import sys
import time
from dataclasses import asdict, dataclass
from queue import Empty, Queue
from threading import Thread

CDP_PORT = 41794
QUERY_HEADER = bytes([0x14, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x03, 0x00, 0x00])
RESP_HEADER = bytes.fromhex("15 00 00 00 01 84 00")
HOSTNAME_OFF = 10
HOSTNAME_LEN = 256
DESC_OFF = 266
DESC_LEN = 128
RESP_LEN = DESC_OFF + DESC_LEN
MAX_TARGETS = 256
MAX_REPLIES = 256
MAX_TIMEOUT = 10
BROADCAST = "255.255.255.255"

_DESC_RE = re.compile(
    r"^(?P<model>.+?)\s+\[v(?P<firmware>[^,\]()]+?)"
    r"(?:\s+\((?P<build_date>[^)]*)\))?"
    r"(?:,\s*#(?P<serial>[0-9A-Fa-f]+))?"
    r"(?:,\s*%(?P<serial_alt>[^\]]+))?"
    r"\]"
)
_MAC_RE = re.compile(r"(?:^|\s+)@E-([0-9A-Fa-f]{12})$")


@dataclass
class CrestronDevice:
    address: str
    hostname: str = ""
    description: str = ""
    model: str = ""
    firmware: str = ""
    build_date: str = ""
    serial: str = ""
    mac: str = ""
    is_control_system: bool = False     # bit 0 of the response flag byte at offset 7
    raw_flag: int = 0

    def as_dict(self) -> dict:
        return asdict(self)


def build_query(local_hostname: str | None = None) -> bytes:
    if local_hostname is None:
        local_hostname = socket.gethostname()
    name = local_hostname[:HOSTNAME_LEN - 1].encode("ascii", "replace")
    body = name + b"\x00" * (HOSTNAME_LEN - len(name))
    return QUERY_HEADER + body


def parse_response(addr: str, payload: bytes) -> CrestronDevice | None:
    if len(payload) != RESP_LEN or not payload.startswith(RESP_HEADER) or payload[8:10] != b"\0\0":
        return None
    fields = []
    for raw in (payload[HOSTNAME_OFF:DESC_OFF], payload[DESC_OFF:]):
        value, _, padding = raw.partition(b"\0")
        text = value.decode("latin1")
        if any(padding) or (text and not text.isprintable()):
            return None
        fields.append(text.strip())
    hostname, desc = fields
    if not hostname and not desc:
        return None
    flag = payload[7]
    dev = CrestronDevice(address=addr, hostname=hostname, description=desc,
                         is_control_system=bool(flag & 0x01), raw_flag=flag)
    mac = _MAC_RE.search(desc)
    if mac:
        dev.mac = mac[1]
        desc = desc[:mac.start()]
    m = _DESC_RE.fullmatch(desc)
    if m:
        dev.model = m["model"].strip()
        dev.firmware = m["firmware"].strip()
        dev.build_date = (m["build_date"] or "").strip()
        dev.serial = (m["serial"] or m["serial_alt"] or "").strip()
    return dev


class DiscoveryError(ValueError):
    pass


def _resolve_host(name: str, deadline: float) -> str:
    label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    if (len(name) > 254 or re.fullmatch(r"[.0-9-]+", name) or
            not re.fullmatch(rf"{label}(?:\.{label})*\.?", name)):
        raise DiscoveryError("target must be an IPv4 host, CIDR or last-octet range")
    result: Queue[str | OSError] = Queue(maxsize=1)

    def resolve() -> None:
        try:
            result.put(socket.gethostbyname(name))
        except OSError as exc:
            result.put(exc)

    # The system resolver has its own timeout and can outlive the UDP budget.
    Thread(target=resolve, daemon=True).start()
    try:
        value = result.get(timeout=max(0, deadline - time.monotonic()))
    except Empty:
        raise DiscoveryError("timed out resolving the target hostname") from None
    if isinstance(value, OSError):
        raise DiscoveryError(f"cannot resolve IPv4 hostname {name}") from value
    return value


def _expand_targets(spec: str, deadline: float) -> tuple[list[str], bool]:
    if spec in ("broadcast", BROADCAST, "*"):
        return [BROADCAST], True
    if "/" in spec:
        network = ipaddress.IPv4Network(spec, strict=False)
        if network.num_addresses > MAX_TARGETS:
            raise DiscoveryError(f"CIDR exceeds the limit of {MAX_TARGETS} addresses")
        addresses = list(network.hosts())
    elif match := re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)", spec, re.ASCII):
        first = ipaddress.IPv4Address(match[1] + match[2])
        last = ipaddress.IPv4Address(match[1] + match[3])
        if first > last:
            raise DiscoveryError("range start must be at or below its end")
        addresses = [ipaddress.IPv4Address(i) for i in range(int(first), int(last) + 1)]
    else:
        try:
            address = ipaddress.IPv4Address(spec)
        except ipaddress.AddressValueError:
            address = ipaddress.IPv4Address(_resolve_host(spec, deadline))
        addresses = [address]
    if any(ip.is_multicast or ip.is_unspecified or str(ip) == BROADCAST for ip in addresses):
        raise DiscoveryError("expected a unicast IPv4 target")
    return [str(ip) for ip in addresses], False


def _socket_error(exc: OSError, source: str) -> DiscoveryError:
    code = getattr(exc, "winerror", None) or exc.errno
    if code in (errno.EADDRINUSE, 10048):
        return DiscoveryError(f"UDP port {CDP_PORT} is in use on {source}. Close the other discovery listener.")
    if code in (errno.EACCES, errno.EPERM, 10013):
        return DiscoveryError(f"permission denied for UDP port {CDP_PORT}. Check socket permissions "
                              "and whether another application has reserved the port.")
    if code in (errno.EADDRNOTAVAIL, errno.ENODEV, errno.ENXIO, errno.ENETDOWN, errno.ENETUNREACH,
                errno.EHOSTUNREACH, 10049, 10050, 10051, 10065):
        return DiscoveryError(f"no usable IPv4 interface or route from {source}. "
                              "Select a local IPv4 address with --source.")
    return DiscoveryError(f"UDP discovery on {source}:{CDP_PORT} failed ({exc})")


def discover(spec: str = "broadcast", timeout: float = 2.5, local_hostname: str | None = None,
             retries: int = 1, *, source: str = "0.0.0.0") -> list[CrestronDevice]:
    if retries != 1:
        raise DiscoveryError("discovery sends exactly one query per address")
    if not 0 < timeout <= MAX_TIMEOUT:
        raise DiscoveryError(f"timeout must be greater than zero and at most {MAX_TIMEOUT} seconds")
    deadline = time.monotonic() + timeout
    source_ip = ipaddress.IPv4Address(source)
    if source_ip.is_multicast or str(source_ip) == BROADCAST:
        raise DiscoveryError("--source must be a local IPv4 address")
    targets, broadcast = _expand_targets(spec, deadline)
    wanted = set(targets)
    found: dict[str, CrestronDevice] = {}
    try:
        query = build_query(local_hostname)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            if broadcast:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            # Devices reply to the well-known port even if a query used an ephemeral source port.
            sock.bind((source, CDP_PORT))
            for ip in targets:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise DiscoveryError("discovery timed out before sending all queries")
                sock.settimeout(remaining)
                sock.sendto(query, (ip, CDP_PORT))
            for _ in range(MAX_REPLIES):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    data, (ip, port) = sock.recvfrom(RESP_LEN + 1)
                except TimeoutError:
                    break
                except OSError as exc:
                    # Winsock reports oversized datagrams and ICMP port-unreachable here.
                    code = getattr(exc, "winerror", None) or exc.errno
                    if code in (errno.EMSGSIZE, 10040, 10054):
                        continue
                    raise
                if port != CDP_PORT or ip in found or (not broadcast and ip not in wanted):
                    continue
                device = parse_response(ip, data)
                if device:
                    found[ip] = device
                    if not broadcast and len(found) == len(targets):
                        break
    except OSError as exc:
        raise _socket_error(exc, source) from exc
    return sorted(found.values(), key=lambda d: ipaddress.IPv4Address(d.address))


def _fmt_table(devs: list[CrestronDevice]) -> str:
    if not devs:
        return "(no devices responded)"
    rows = [("HOSTNAME", "MODEL", "ADDRESS", "MAC", "FIRMWARE / VERSION")]
    rows.extend((d.hostname, d.model, d.address, d.mac, d.firmware or d.description) for d in devs)
    widths = [max(map(len, column)) for column in zip(*rows)]
    return "\n".join("  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
                     for row in rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="simplwin discover", description="Find Crestron devices over IPv4 UDP.")
    ap.add_argument("target", nargs="?", default="broadcast",
                    help="hostname, IPv4 address, CIDR or last-octet range (default: local broadcast)")
    ap.add_argument("--source", default="0.0.0.0", metavar="IP", help="local IPv4 address to bind")
    ap.add_argument("--timeout", type=float, default=2.5, metavar="SECONDS",
                    help=f"total discovery time (default 2.5, maximum {MAX_TIMEOUT} seconds)")
    ap.add_argument("--retries", type=int, choices=[1], default=1, help=argparse.SUPPRESS)
    ap.add_argument("--hostname", help="hostname to embed in the query (default: this host)")
    ap.add_argument("--json", action="store_true", help="print device records as JSON")
    args = ap.parse_args(argv)
    try:
        devs = discover(args.target, timeout=args.timeout, local_hostname=args.hostname, source=args.source)
    except ValueError as exc:
        print(f"{ap.prog}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps([d.as_dict() for d in devs], indent=2) if args.json else _fmt_table(devs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
