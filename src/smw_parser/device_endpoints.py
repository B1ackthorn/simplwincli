from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from . import parse_smw, pin_names, render_smw
else:  # Preserve direct `python device_endpoints.py` use.
    import parse_smw
    import pin_names
    import render_smw


# Match the entire cue so WebServerIpAddress qualifies but "IP Address Allowed" does not.
_IP_NAME_RE = re.compile(
    r"^(?:(?:[a-z]*\s*)?ip[\s_]?addr(?:ess)?|ipaddress|host(?:name)?"
    r"|[a-z]*ipaddress)$",
    re.I,
)
# Some modules spell the port cue #Port or Port Number.
_PORT_NAME_RE = re.compile(r"^[#a-z]*\s*port(?:\s*number)?$", re.I)
_USER_NAME_RE = re.compile(r"^(?:user[\s_]?name|login)$", re.I)
_PASS_NAME_RE = re.compile(r"^(?:password|passwd|pass)$", re.I)
_TRANSPORT_NAME_RE = re.compile(r"transport|protocol|telnet|ssh|tcp|udp", re.I)

# Dropdowns join the cue name and choices with commas, as in IP_Transport_Type,0d,1d.
_ENUM_NAME_RE = re.compile(r",")


def _is_ip_name(name: str) -> bool:
    return bool(name and not _ENUM_NAME_RE.search(name) and _IP_NAME_RE.match(name.strip()))


def _is_port_name(name: str) -> bool:
    return bool(name and not _ENUM_NAME_RE.search(name) and _PORT_NAME_RE.match(name.strip()))


def _is_user_name(name: str) -> bool:
    return bool(name and not _ENUM_NAME_RE.search(name) and _USER_NAME_RE.match(name.strip()))


def _is_pass_name(name: str) -> bool:
    return bool(name and not _ENUM_NAME_RE.search(name) and _PASS_NAME_RE.match(name.strip()))


# The positional fallback uses layouts verified on module instances without sibling interfaces.
@dataclass
class CatalogEntry:
    ip_param: int | None = None
    port_param: int | None = None
    user_param: int | None = None
    pass_param: int | None = None
    transport: str | None = None
    notes: str = ""
    # Resolves (ip_param, port_param) for modules whose layout varies by version.
    resolve: "callable | None" = None


def _tcp_ip_client_layout(sym) -> tuple[int | None, int | None]:
    """The last stored parameter index distinguishes TCP_IP_CLIENT layouts even when P5 is blank."""
    maxp = max(sym.params, default=0)
    if maxp >= 5:
        return 5, 6
    return 2, 3


_MODULE_CATALOG: list[tuple[re.Pattern, CatalogEntry]] = [
    (re.compile(r"biamp tesira command processor ip", re.I),
     CatalogEntry(ip_param=3, user_param=4, transport="tcp",
                  notes="P3=IP, P1=CmdProcID, P2=transport(0d=tcp/1d=udp), P4=user, P5=pass")),
    # TCP/IP Client has a variable layout; prefer name resolution when the .ush is local.
    (re.compile(r"tcp[\s_/]?ip[\s_]?client", re.I),
     CatalogEntry(transport="tcp", resolve=_tcp_ip_client_layout,
                  notes="layout-aware: 5-param IP=P5/Port=P6, else IP=P2/Port=P3")),
]


def _catalog_for(clean_name: str) -> CatalogEntry | None:
    for rx, entry in _MODULE_CATALOG:
        if rx.search(clean_name):
            return entry
    return None


def _catalog_ip_port(cat: CatalogEntry, sym) -> tuple[int | None, int | None]:
    if cat.resolve is not None:
        return cat.resolve(sym)
    return cat.ip_param, cat.port_param


# Tesira LevelMute and Router modules share the command processor's socket and need no IP of their own.
_IP_ENDPOINT_RE = re.compile(
    r"command processor ip|tcp[\s_/]?ip[\s_]?client|udp[\s_/]?ip"
    r"|\bip\b.*(?:control|comm|client|driver|display|processor|projector|camera)"
    r"|(?:display|projector|camera|receiver|roboshot)\s+ip\b"
    r"| ip$|ip control|ip v\d|ip\.umc",
    re.I,
)

# A communications-related name alone cannot establish that the module owns an IP address.
_COMM_ADJACENT_RE = re.compile(
    r"tcp[\s_/]?ip|udp[\s_/]?ip|\bip\b|ethernet|telnet|socket"
    r"|tesira|biamp|roboshot|projector|display|receiver|tuner"
    r"|certified driver|\bcec\b|roomview",
    re.I,
)


# SIMPL decimal and hex literals can carry a trailing d or h.
_DEC_LIT_RE = re.compile(r"^(\d+)d$", re.I)
_PLACEHOLDER_VALUES = {"", "i", "0.0.0.0", "x", "tbd", "n/a", "na", "none",
                       "0", "...", "xxx.xxx.xxx.xxx", "0.0.0.1"}


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        v = v[1:-1]
    return v.strip()


def _looks_like_ipv4(v: str) -> bool:
    try:
        ipaddress.IPv4Address(v)
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def _looks_like_hostname(v: str) -> bool:
    if not v or len(v) > 253 or " " in v:
        return False
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", v):
        return False
    return any(c.isalpha() for c in v)


def _validate_ip(raw: str | None) -> tuple[bool, str, str | None]:
    if raw is None:
        return False, "no IP/host param found on module", None
    v = _unquote(raw)
    low = v.lower()
    if low in _PLACEHOLDER_VALUES:
        return False, f"blank/placeholder IP value {v!r}", None
    if _looks_like_ipv4(v):
        return True, "", "ipv4"
    if _looks_like_hostname(v):
        return True, f"controlled by HOSTNAME {v!r} (fragile: DHCP/DNS dependent)", "hostname"
    return False, f"not a valid IP or hostname: {v!r}", None


def _validate_port(raw: str | None) -> tuple[int | None, str]:
    if raw is None:
        return None, ""
    v = _unquote(raw)
    m = _DEC_LIT_RE.match(v)
    if m:
        v = m.group(1)
    if not v:
        return None, ""
    try:
        n = int(v)
    except ValueError:
        return None, f"non-numeric port {raw!r}"
    if not (0 < n <= 65535):
        return None, f"port out of range: {n}"
    return n, ""


def _by_name_fields(sym, pn) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ip": None, "ip_param_name": None, "ip_param_index": None,
        "port": None, "username": None, "password_set": False,
        "transport": None,
    }
    params_by_name = getattr(pn, "params", {}) or {}
    for idx, name in params_by_name.items():
        val = sym.params.get(idx)
        if val is None:
            continue
        if out["ip"] is None and _is_ip_name(name):
            out["ip"] = val
            out["ip_param_name"] = name
            out["ip_param_index"] = idx
        elif out["port"] is None and _is_port_name(name):
            out["port"] = val
        elif out["username"] is None and _is_user_name(name):
            out["username"] = _unquote(val) or None
        elif _is_pass_name(name):
            out["password_set"] = bool(_unquote(val))
        elif _is_transport_value(name, val):
            out["transport"] = _unquote(val)
    return out


def _is_transport_value(name: str, val: str) -> bool:
    if not _unquote(val):
        return False
    if _is_ip_name(name) or _is_port_name(name) or _is_user_name(name) or _is_pass_name(name):
        return False
    return bool(_TRANSPORT_NAME_RE.search(name))


_TRANSPORT_ENUM = {"0": "tcp", "1": "udp", "2": "tcp-ssl"}


def _normalize_transport(val: str | None) -> str | None:
    if not val:
        return None
    v = _unquote(val).lower()
    m = _DEC_LIT_RE.match(v)
    if m:
        return _TRANSPORT_ENUM.get(m.group(1), f"transport#{m.group(1)}")
    if v.isdigit():
        return _TRANSPORT_ENUM.get(v, f"transport#{v}")
    for tok in ("telnet", "ssh", "tcp", "udp", "https", "http"):
        if tok in v:
            return tok
    return v or None


def _device_for(prog, sym) -> "parse_smw.Device | None":
    if sym.device_handle is None:
        return None
    return prog.devices.get(str(sym.device_handle)) or prog.devices.get(sym.device_handle)


def _device_label(prog, sym) -> str:
    cm = render_smw.clean_comment(sym.comment)
    if cm and cm != sym.name:
        return cm
    return render_smw.classify_module(sym, False).clean_name or f"h{sym.handle}"


def _audit_one(prog, sym, pn, mid) -> dict[str, Any] | None:
    by_name = _by_name_fields(sym, pn) if pn else {
        "ip": None, "ip_param_name": None, "ip_param_index": None,
        "port": None, "username": None, "password_set": False, "transport": None,
    }
    source = "name" if by_name["ip_param_name"] else None
    cat = _catalog_for(mid.clean_name)

    ip_raw = by_name["ip"]
    ip_param_name = by_name["ip_param_name"]
    port_raw = by_name["port"]
    transport = by_name["transport"]
    username = by_name["username"]

    # A present but blank IP parameter still identifies the endpoint field.
    cat_ip_param = None
    if ip_raw is None and cat is not None:
        idx_ip, idx_port = _catalog_ip_port(cat, sym)
        if idx_ip is not None and idx_ip in sym.params:
            cat_ip_param = idx_ip
            ip_raw = sym.params.get(idx_ip)
            ip_param_name = f"P{idx_ip} (positional: IP_Address)"
            source = "catalog"
            if port_raw is None and idx_port is not None:
                port_raw = sym.params.get(idx_port)
        if username is None and cat.user_param is not None:
            username = _unquote(sym.params.get(cat.user_param, "")) or None
    if transport is None and cat and cat.transport:
        transport = cat.transport

    # A library-only module may have no local cue definitions.
    if ip_raw is None:
        for idx, val in sorted(sym.params.items()):
            u = _unquote(val)
            if _looks_like_ipv4(u) or (u.lower() in _PLACEHOLDER_VALUES and u and len(u) <= 4):
                ip_raw = val
                ip_param_name = f"P{idx} (heuristic: IP-shaped value)"
                source = "heuristic"
                break

    # Device-DB-backed comm symbols keep the address in the Dv record, which is not resolved here.
    dev = _device_for(prog, sym)
    db_backed = sym.device_handle is not None
    if ip_raw is None and db_backed and dev is not None:
        ad = (dev.address or "").strip()
        if _looks_like_ipv4(_unquote(ad)):
            ip_raw = ad
            ip_param_name = "Dv.Ad (device-record address)"
            source = "device_record"

    owns_ip_endpoint = bool(
        _IP_ENDPOINT_RE.search(mid.clean_name) or _IP_ENDPOINT_RE.search(sym.name or "")
        or cat_ip_param is not None
        or (cat is not None and (cat.ip_param is not None or cat.resolve is not None))
    )
    name_family = bool(_COMM_ADJACENT_RE.search(mid.clean_name) or
                       _COMM_ADJACENT_RE.search(sym.name or ""))
    if ip_raw is None and not (owns_ip_endpoint or by_name["ip_param_name"]):
        return None

    # An unlocatable IP field is unresolved, while a located empty field is invalid.
    ip_located = bool(by_name["ip_param_name"]
                      or cat_ip_param is not None
                      or source in ("heuristic", "device_record"))

    valid, issue, kind = _validate_ip(ip_raw)
    port, port_issue = _validate_port(port_raw)
    if port_issue and ip_raw is not None and not issue:
        issue = port_issue
        valid = False

    transport = _normalize_transport(transport)
    if not transport:
        transport = "serial" if (db_backed and not name_family) else None

    status = "invalid" if not valid else (
        "warn" if kind == "hostname" else "ok")
    if ip_raw is None and not ip_located:
        status = "unresolved"
        valid = None
        issue = ("IP-endpoint module but its IP field is not a readable module "
                 "param here (interface .umc/.ush not program-local, or IP set "
                 "via device config / a paired TCP/IP Client) — confirm manually")
    if ip_raw is None and db_backed:
        status = "db_backed"
        valid = None  # tri-state: unknown; the Dv record holds the address
        issue = ("address is in the Crestron device record (Dv), not a module "
                 "param — resolve via the device-DB endpoint auditor")

    label = _device_label(prog, sym)
    return {
        "device": label,
        "module": mid.clean_name + (f" v{mid.version}" if mid.version else ""),
        "handle": sym.handle,
        "carriage": mid.carriage,
        "ip": _unquote(ip_raw) if ip_raw is not None else None,
        "ip_raw": ip_raw,
        "ip_param_name": ip_param_name,
        "ip_kind": kind,
        "port": port,
        "transport": transport,
        "username": username,
        "valid": valid,
        "status": status,
        "issue": issue,
        "source": source or ("db_backed" if db_backed else "none"),
        "db_backed": db_backed,
        "ip_located": ip_located,
        "by_name": source == "name",
    }


def audit_endpoints(prog: "parse_smw.Program", smw_dir: str | Path) -> list[dict[str, Any]]:
    resolver = pin_names.PinNameResolver(Path(smw_dir))
    tree = render_smw.ProgramTree(prog)
    results: list[dict[str, Any]] = []
    for h, sym in prog.symbols.items():
        if tree.is_folder(sym):
            continue
        mid = render_smw.classify_module(sym, False)
        name = sym.name or ""
        name_says_conn = bool(_COMM_ADJACENT_RE.search(name)
                              or _COMM_ADJACENT_RE.search(mid.clean_name)
                              or _IP_ENDPOINT_RE.search(name)
                              or _IP_ENDPOINT_RE.search(mid.clean_name))
        pn = resolver(sym) if sym.params else None
        param_says_conn = bool(pn and any(_is_ip_name(n) for n in (getattr(pn, "params", {}) or {}).values()))
        if not (name_says_conn or param_says_conn):
            continue
        res = _audit_one(prog, sym, pn, mid)
        if res is not None:
            results.append(res)

    order = {"invalid": 0, "warn": 1, "unresolved": 2, "db_backed": 3, "ok": 4}
    results.sort(key=lambda r: (order.get(r["status"], 5), r["device"]))
    return results


def _fmt_line(r: dict[str, Any]) -> str:
    mark = {"invalid": "[INVALID]", "warn": "[WARN]", "unresolved": "[UNRESOLVED]",
            "db_backed": "[DB?]", "ok": "[ok]"}.get(r["status"], "[?]")
    ip = r["ip"] if r["ip"] is not None else "<none>"
    pn = r["ip_param_name"] or "?"
    extra = []
    if r["port"]:
        extra.append(f"port={r['port']}")
    if r["transport"]:
        extra.append(f"{r['transport']}")
    if r["username"]:
        extra.append(f"user={r['username']}")
    tail = ("  " + " ".join(extra)) if extra else ""
    issue = f"  -- {r['issue']}" if r["issue"] else ""
    return (f"{mark:9} {r['device']}: {pn}={ip!r}{tail}"
            f"   ({r['module']} h{r['handle']}, src={r['source']}){issue}")


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(description="Audit device connection endpoints in a .smw")
    ap.add_argument("path", help=".smw file")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = ap.parse_args(argv)
    try:
        prog = parse_smw.Program.load(args.path)
    except (ValueError, OSError) as e:
        print(f"cannot parse {args.path}: {str(e)[:200]}", file=sys.stderr)
        return 1
    rows = audit_endpoints(prog, Path(args.path).parent)
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    if args.json:
        import json
        print(json.dumps(rows, indent=2))
    else:
        from collections import Counter
        c = Counter(r["status"] for r in rows)
        print(f"{len(rows)} endpoint(s): {c['invalid']} invalid, "
              f"{c['warn']} hostname-fragility, {c['unresolved']} unresolved, "
              f"{c['db_backed']} device-DB-deferred, {c['ok']} ok")
        for r in rows:
            print(_fmt_line(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
