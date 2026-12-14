from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import parse_smw  # noqa: E402
import device_endpoints as de  # noqa: E402
from simpl_compiler.tests.owner_inputs import owner_input  # noqa: E402

LARGE_PROGRAM = owner_input("large-program")


def _sym(name, *, inputs=None, outputs=None, params=None, comment="", dvh=None):
    return parse_smw.Symbol(
        handle=1, name=name, smc=999, parent=None, comment=comment,
        inputs=inputs or {}, outputs=outputs or {}, params=params or {},
        device_handle=dvh, extras={})


def _prog(sym):
    return parse_smw.Program(path="x", raw=None, symbols={sym.handle: sym})


def test_validate_ip():
    assert de._validate_ip("I")[0] is False
    assert de._validate_ip("")[0] is False
    assert de._validate_ip("0.0.0.0")[0] is False
    assert de._validate_ip("'198.51.100.54'")[0] is True
    ok, _, kind = de._validate_ip("203.0.113.5")
    assert ok and kind == "ipv4"
    ok, issue, kind = de._validate_ip("biamp-host")
    assert ok and kind == "hostname" and "HOSTNAME" in issue


def test_validate_port():
    assert de._validate_port("80d") == (80, "")
    assert de._validate_port("20060d")[0] == 20060
    assert de._validate_port("999999")[0] is None
    assert de._validate_port("abc")[0] is None


def test_is_ip_name_rejects_enums():
    assert de._is_ip_name("IP_Address")
    assert de._is_ip_name("Ipaddress")
    assert de._is_ip_name("HostName")
    assert not de._is_ip_name("IP_Transport_Type,0d,1d")
    assert not de._is_ip_name("IP Address Allowed")


def test_biamp_catalog_invalid():
    sym = _sym("Biamp Tesira Command Processor IP v3.2.umc",
               outputs={1: 5}, comment="X-60 [AV Rack]",
               params={1: "0d", 2: "0d", 3: "I", 4: "default"})
    rows = de.audit_endpoints(_prog(sym), HERE)
    assert len(rows) == 1
    r = rows[0]
    assert r["status"] == "invalid" and r["ip"] == "I"
    assert r["device"] == "X-60 [AV Rack]" and r["transport"] == "tcp"


def test_biamp_catalog_valid_and_hostname():
    ok = de.audit_endpoints(_prog(_sym(
        "Biamp Tesira Command Processor IP v3.2.umc", outputs={1: 5},
        params={3: "198.51.100.54"})), HERE)
    assert ok[0]["status"] == "ok"
    warn = de.audit_endpoints(_prog(_sym(
        "Biamp Tesira Command Processor IP v3.2.umc", outputs={1: 5},
        params={3: "biamp-rack-1"})), HERE)
    assert warn[0]["status"] == "warn" and warn[0]["ip_kind"] == "hostname"


def test_non_connection_module_skipped():
    assert de.audit_endpoints(_prog(_sym("OR", inputs={1: 5}, outputs={1: 6})), HERE) == []


def test_large_program_hostname_biamps(installed_device_cues):
    if not LARGE_PROGRAM.exists():
        return
    prog = parse_smw.Program.load(LARGE_PROGRAM)
    rows = de.audit_endpoints(prog, LARGE_PROGRAM.parent)
    warns = [r for r in rows if r["status"] == "warn"]
    assert len(warns) >= 3 and all("biamp" in r["module"].lower() for r in warns)
    assert all(r["status"] != "invalid" for r in rows)


import device_connectivity as dc  # noqa: E402

_NETSTAT = """Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN
tcp        0      0 127.0.0.1:6379          127.0.0.1:33148         ESTABLISHED
tcp        0      0 203.0.113.201:23154        203.0.113.202:41801        ESTABLISHED
tcp        0   1104 ::ffff:203.0.113.201:22    ::ffff:198.51.100.111:54248 ESTABLISHED
"""


def test_parse_established_peers():
    peers = dc.parse_established_peers(_NETSTAT)
    assert peers == {"203.0.113.202", "198.51.100.111"}


def test_connectivity_not_connected():
    sym = _sym("Biamp Tesira Command Processor IP v3.2.umc",
               outputs={1: 5}, comment="X-60", params={3: "203.0.113.205"})
    rows, peers = dc.audit_connectivity(_prog(sym), HERE, _NETSTAT,
                                        exclude_peers={"198.51.100.111"})
    assert peers == ["203.0.113.202"]
    assert len(rows) == 1 and rows[0]["tcp_connected"] is False
    assert rows[0]["verdict"].startswith("NOT CONNECTED")


def test_connectivity_connected():
    sym = _sym("Biamp Tesira Command Processor IP v3.2.umc",
               outputs={1: 5}, comment="X-60", params={3: "203.0.113.202"})
    rows, _ = dc.audit_connectivity(_prog(sym), HERE, _NETSTAT,
                                    exclude_peers={"198.51.100.111"})
    assert rows[0]["tcp_connected"] is True and rows[0]["verdict"].startswith("CONNECTED")


def test_connectivity_misconfigured_beats_netstat():
    sym = _sym("Biamp Tesira Command Processor IP v3.2.umc",
               outputs={1: 5}, comment="X-60", params={3: "I"})
    rows, _ = dc.audit_connectivity(_prog(sym), HERE, _NETSTAT)
    assert rows[0]["verdict"].startswith("MISCONFIGURED")


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        try:
            fn()
            passed += 1
            print(f"  ok  {fn.__name__}")
        except Exception:
            print(f"FAIL  {fn.__name__}")
            traceback.print_exc()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
