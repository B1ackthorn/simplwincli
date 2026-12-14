from __future__ import annotations

import ctypes
import ctypes.util
import ipaddress
import re
import socket
import sys
from dataclasses import dataclass
from typing import Any

CONNECTED_SUBNETS = "connected-subnets"
OPERATOR_LIST = "operator-list"
MAX_ENTRIES = 256

_HOSTNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
# A mistyped address must not become a hostname that DNS may answer.
_NUMERIC = re.compile(r"[0-9.]+\Z|.*[:/]")

_IFF_UP = 0x1
_IFF_LOOPBACK = 0x8

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class _IfAddrs(ctypes.Structure):
    pass


_IfAddrs._fields_ = [
    ("next", ctypes.POINTER(_IfAddrs)),
    ("name", ctypes.c_char_p),
    ("flags", ctypes.c_uint),
    ("addr", ctypes.c_void_p),
    ("netmask", ctypes.c_void_p),
    ("destination", ctypes.c_void_p),
    ("data", ctypes.c_void_p),
]


def _family(pointer: int) -> int:
    # BSD sockaddr starts with a length byte; Linux stores the family in both bytes.
    if sys.platform.startswith("linux"):
        return ctypes.c_ushort.from_address(pointer).value
    return ctypes.c_ubyte.from_address(pointer + 1).value


def connected_networks() -> tuple[Network, ...]:
    name = ctypes.util.find_library("c")
    try:
        libc = ctypes.CDLL(name, use_errno=True)
        getifaddrs, freeifaddrs = libc.getifaddrs, libc.freeifaddrs
    except (OSError, AttributeError, TypeError):
        return ()
    getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(_IfAddrs))]
    freeifaddrs.argtypes = [ctypes.POINTER(_IfAddrs)]
    head = ctypes.POINTER(_IfAddrs)()
    if getifaddrs(ctypes.byref(head)) != 0:
        return ()
    found: set[Network] = set()
    try:
        node = head
        while node:
            entry = node.contents
            node = entry.next
            if not entry.addr or not entry.netmask:
                continue
            if not entry.flags & _IFF_UP or entry.flags & _IFF_LOOPBACK:
                continue
            family = _family(entry.addr)
            if family == socket.AF_INET:
                offset, size = 4, 4
            elif family == socket.AF_INET6:
                offset, size = 8, 16
            else:
                continue
            address = int.from_bytes(ctypes.string_at(entry.addr + offset, size), "big")
            mask = int.from_bytes(ctypes.string_at(entry.netmask + offset, size), "big")
            prefix = mask.bit_count()
            if mask != ((1 << prefix) - 1) << (size * 8 - prefix):
                continue
            network = ipaddress.ip_network((address & mask, prefix))
            if not network.is_loopback:
                found.add(network)
    finally:
        freeifaddrs(head)
    return tuple(sorted(found, key=lambda item: (item.version, item)))


@dataclass(frozen=True)
class HostScope:
    source: str
    networks: tuple[Network, ...] = ()
    hostnames: tuple[str, ...] = ()

    @classmethod
    def parse(cls, text: str) -> "HostScope":
        networks: list[Network] = []
        hostnames: list[str] = []
        entries = [item.strip() for item in text.split(",") if item.strip()]
        if not entries or len(entries) > MAX_ENTRIES:
            raise ValueError(f"name from 1 to {MAX_ENTRIES} addresses, CIDR ranges or hostnames")
        for entry in entries:
            try:
                networks.append(ipaddress.ip_network(entry, strict=True))
                continue
            except ValueError:
                pass
            if _NUMERIC.match(entry) or not _HOSTNAME.fullmatch(entry):
                raise ValueError(f"{entry!r} is not an address, a CIDR range or a hostname")
            hostnames.append(entry.casefold().rstrip("."))
        return cls(
            OPERATOR_LIST,
            tuple(sorted(set(networks), key=lambda item: (item.version, item))),
            tuple(sorted(set(hostnames))),
        )

    @classmethod
    def connected(cls) -> "HostScope":
        return cls(CONNECTED_SUBNETS, connected_networks())

    def permits(self, host: str) -> bool:
        """A name is matched as written and never resolved, so DNS cannot widen the scope."""

        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return host.casefold().rstrip(".") in self.hostnames
        return any(address.version == network.version and address in network for network in self.networks)

    def report(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "networks": [str(network) for network in self.networks],
            "hostnames": list(self.hostnames),
        }
