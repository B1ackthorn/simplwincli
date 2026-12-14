#!/usr/bin/env python3
"""Inspect SIMPL signal events over the processor's Text Console."""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
from simplwin_session import actor as session_actor  # noqa: E402
from simplwin_session import transports as session_transports  # noqa: E402

CTP_PORT = 41795         # plain text-CTP, available only with authentication disabled
SSH_PORT = 22
CIP_PORT = 41794         # CIP-Direct/CRPC port; accepts normal-CIP sign-on
SECURE_CIP_PORT = 41796  # TLS-wrapped CIP-Direct on current 4-Series firmware
DEFAULT_CMD_TIMEOUT = 8.0
CONSOLE_QUIET_S = 2.0         # after the input ends, wait this long for the last replies
CONSOLE_DRAIN_MAX_S = 30.0
DEFAULT_TRANSPORT = "ssh"
MAX_TRUST_FILE_BYTES = 2 * 1024 * 1024

_NAME_TO_HANDLE: dict[str, int] = {}
_HANDLE_TO_NAME: dict[int, str] = {}
_SYMSETSIG_CACHE: dict[int, list[dict[str, object]]] | None = None

CIP_NORMAL_CONNECT = 0x01
CIP_CONNECT_RESPONSE = 0x02
CIP_NORMAL_DATA = 0x05
CIP_PROGRAM_READY = 0x0F
CIP_DIGITAL_JOIN = 0x27


def _normalize_name(n: str) -> str:
    """Strip the IDE's leading `//` filtered marker for lookup purposes."""
    n = n.strip()
    return n[2:].strip() if n.startswith("//") else n


_SIGNAL_TYPES = ("digital", "analog", "serial")


def load_signal_map(sig_path: str) -> int:
    """Load names from the running build's .sig; a source handle is not a runtime signal number."""
    global _NAME_TO_HANDLE, _HANDLE_TO_NAME
    path = Path(sig_path)
    if path.suffix.lower() == ".smw":
        raise ValueError(
            f"{path.name} numbers signals by source handle, which can differ from the running "
            "program's signal numbers. Supply the .sig emitted with the running build, or pass "
            "signal numbers"
        )
    from smw_parser.sig_parser import parse_sig
    document = parse_sig(path)
    counts: dict[str, int] = {}
    n2h: dict[str, int] = {}
    for entry in document.entries:
        name = _normalize_name(entry.name)
        if entry.source != "top" or entry.type not in _SIGNAL_TYPES or not name:
            continue
        counts[name] = counts.get(name, 0) + 1
        n2h[name] = entry.signum
    for name, count in counts.items():
        if count > 1:
            del n2h[name]
    _NAME_TO_HANDLE = n2h
    _HANDLE_TO_NAME = {signum: name for name, signum in n2h.items()}
    return len(n2h)


def resolve_signal(token: str) -> int | None:
    s = token.strip()
    if not s:
        return None
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s, 10)
    except ValueError:
        pass
    return _NAME_TO_HANDLE.get(_normalize_name(s))


def _cip_packet(ptype: int, payload: bytes) -> bytes:
    return bytes([ptype]) + struct.pack(">H", len(payload)) + payload


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError("socket closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _recv_cip_packet(sock: socket.socket) -> tuple[int, bytes]:
    header = _recv_exact(sock, 3)
    ptype = header[0]
    length = struct.unpack(">H", header[1:])[0]
    return ptype, _recv_exact(sock, length)


def _parse_ipid(ipid: str) -> int:
    value = int(ipid.strip(), 16)
    if not 0 <= value <= 0xFF:
        raise ValueError("only 8-bit IPIDs are supported for normal-CIP join stimulus")
    return value


def _cip_sign_on(sock: socket.socket, ipid: int) -> tuple[int, int, int]:
    # The processor sends a ProgramReady packet before the connect response; skip it.
    payload = (
        b"\x0a\x00\x0b\x00"
        + bytes([ipid])
        + bytes.fromhex("a34240020000d10100")
    )
    sock.sendall(_cip_packet(CIP_NORMAL_CONNECT, payload))
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        ptype, data = _recv_cip_packet(sock)
        if ptype == CIP_PROGRAM_READY:
            continue
        if ptype != CIP_CONNECT_RESPONSE:
            raise RuntimeError(f"unexpected CIP packet 0x{ptype:02x}: {data.hex()}")
        if len(data) < 3:
            raise RuntimeError(f"short CIP connect response: {data.hex()}")
        handler = struct.unpack(">h", data[:2])[0]
        mode = data[2]
        flags = data[3] if len(data) > 3 else 0
        if handler < 0:
            raise RuntimeError(f"CIP sign-on rejected: handler={handler} mode=0x{mode:02x}")
        return handler, mode, flags
    raise TimeoutError("no CIP connect response after sign-on")


def _digital_join_payload(join: int, value: bool) -> bytes:
    if not 1 <= join <= 0x7FFF:
        raise ValueError("join must be in range 1..32767")
    encoded = join - 1
    high = encoded & 0xFF
    low = (encoded >> 8) & 0x7F
    if not value:
        low |= 0x80
    return bytes([0x00, 0x00, 0x03, CIP_DIGITAL_JOIN, high, low])


def _send_digital_join(sock: socket.socket, join: int, value: bool) -> None:
    sock.sendall(_cip_packet(CIP_NORMAL_DATA, _digital_join_payload(join, value)))


def send_cip_digital_join(
    host: str,
    *,
    ipid: str,
    join: int,
    value: bool,
    port: int | None = None,
    secure: bool = True,
    allow_insecure_legacy: bool = False,
    tls_ca_file: str | Path | None = None,
    tls_server_name: str | None = None,
    timeout: float = 5.0,
    pulse_ms: int | None = None,
) -> tuple[int, int, int]:
    if secure and allow_insecure_legacy:
        raise ValueError("secure and allow_insecure_legacy are mutually exclusive")
    if not secure and not allow_insecure_legacy:
        raise ValueError(
            "plain CIP is disabled; explicitly allow insecure legacy CIP"
        )
    if port is None:
        port = SECURE_CIP_PORT if secure else CIP_PORT
    ca_file: Path | None = None
    if secure:
        if tls_ca_file is None or not tls_server_name:
            raise ValueError(
                "secure CIP requires tls_ca_file and tls_server_name"
            )
        ca_file = Path(tls_ca_file).expanduser().absolute()
        if ca_file.is_symlink() or not ca_file.is_file():
            raise ValueError("tls_ca_file must be a regular non-symlink file")
        if ca_file.stat().st_size > MAX_TRUST_FILE_BYTES:
            raise ValueError("tls_ca_file exceeds the 2 MiB trust-file limit")
    raw_sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if secure:
            assert ca_file is not None
            ctx = ssl.create_default_context(cafile=str(ca_file))
            sock = ctx.wrap_socket(raw_sock, server_hostname=tls_server_name)
        else:
            sock = raw_sock
        sock.settimeout(timeout)
        handler, mode, flags = _cip_sign_on(sock, _parse_ipid(ipid))
        _send_digital_join(sock, join, value)
        if pulse_ms is not None:
            time.sleep(max(0, pulse_ms) / 1000.0)
            _send_digital_join(sock, join, not value)
        return handler, mode, flags
    finally:
        raw_sock.close()


ISTAT_PROG_SYM_RE = re.compile(
    r"^Sym\s+(?P<sym>\d+):\s+\S+\s+\((?P<path>[^)]+)\)",
    re.MULTILINE,
)
ISTAT_SIG_BLOCK_RE = re.compile(
    r"^Sig\s+(?P<sig>\d{8}):(?P<body>.*?)(?=^Sig\s+\d{8}:|\Z)",
    re.MULTILINE | re.DOTALL,
)
ISTAT_SIG_CNX_RE = re.compile(
    r"Cnx\d+\s+->\s+Symbol\s+\S+\s+\((?P<path>[^)]+)\)\s+Pos\s+(?P<pos>\d+)"
)


def _build_symsetsig_map(client: "CtpClient", timeout: float) -> dict[int, list[dict[str, object]]]:
    """Join ISTAT SIG handles to ISTAT PROG symbols by their connection path."""
    global _SYMSETSIG_CACHE
    if _SYMSETSIG_CACHE is not None:
        return _SYMSETSIG_CACHE

    prog_text = client.run_command("istat prog", timeout=max(timeout, 20.0))
    path_to_sym = {
        m.group("path"): int(m.group("sym"))
        for m in ISTAT_PROG_SYM_RE.finditer(prog_text)
    }
    sig_text = client.run_command("istat sig", timeout=max(timeout, 30.0))
    mapping: dict[int, list[dict[str, object]]] = {}
    for block in ISTAT_SIG_BLOCK_RE.finditer(sig_text):
        # ISTAT SIG prints the SMW handle in decimal, while dbgsignal prints it in hex.
        sig_num = int(block.group("sig"), 10)
        conns: list[dict[str, object]] = []
        for cnx in ISTAT_SIG_CNX_RE.finditer(block.group("body")):
            path = cnx.group("path")
            runtime_sym = path_to_sym.get(path)
            if runtime_sym is None:
                continue
            conns.append({
                "runtime_sym": runtime_sym,
                "index": int(cnx.group("pos")),
                "path": path,
            })
        if conns:
            mapping[sig_num] = conns

    _SYMSETSIG_CACHE = mapping
    return mapping


def resolve_symsetsig_target(client: "CtpClient", handle: int, timeout: float) -> dict[str, object] | None:
    conns = _build_symsetsig_map(client, timeout).get(handle, [])
    # A logic symbol ("S-" path) is preferred over device-slot fan-out.
    logic = [c for c in conns if isinstance(c.get("path"), str) and str(c["path"]).startswith("S-")]
    return (logic or conns)[0] if conns else None

DBGSIGNAL_SYNC_RE = re.compile(r"[0-9A-Fa-f]{4,16}:\d+=(?P<val>.*?)\s*$", re.MULTILINE)


def _dbgsignal_sync_value(text: str) -> str | None:
    """In a synchronous reply the number before the equals sign is the program slot."""

    match = DBGSIGNAL_SYNC_RE.search(text)
    return match.group("val").strip() if match else None


# SIMPL Windows debug logs and splusdbgtx show named events with an arrow before the value.
SIG_LINE_RE = re.compile(
    r"^(?P<lead_comment>//\s*)?"
    r"(?:(?P<ts>\d+\s*ms|\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*:\s*)?"
    r"(?P<inner_comment>//\s*)?"
    r"(?P<sig>\S[^\r\n]*?)\s*->\s*"
    r"(?P<val>.*?)\s*$"
)
# On 4-Series, dbgsignal wraps numeric events in SOH/ETX. Enabling time adds a decimal tick prefix.
NUMERIC_SIG_RE = re.compile(
    r"^[\x00-\x08\x0b-\x1f]*"
    r"(?:(?P<ticks>\d+):)?"
    r"(?P<sig>[0-9A-Fa-f]{4,16}):(?P<slot>\d+)=(?P<val>.*?)"
    r"[\x00-\x08\x0b-\x1f]*$"
)
TS_MS_RE = re.compile(r"^(\d+)\s*ms$")
TS_HMS_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?$")
ANALOG_DEC_RE = re.compile(r"^(-?\d+)d$")
HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")

NOISE_PREFIXES = ("[Console Data]", "[SIMPL+ Trace]")


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def parse_ts_to_ms(raw: str) -> int | None:
    if raw is None:
        return None
    m = TS_MS_RE.match(raw)
    if m:
        return int(m.group(1))
    m = TS_HMS_RE.match(raw)
    if m:
        h, mi, s, frac = m.groups()
        ms = int(h) * 3600_000 + int(mi) * 60_000 + int(s) * 1000
        if frac:
            ms += int((frac + "000")[:3])
        return ms
    return None


def classify_value(raw: str) -> tuple[str, object]:
    s = raw.strip()
    if s == "<empty>" or s == "":
        return ("serial", "")
    m = ANALOG_DEC_RE.match(s)
    if m:
        return ("analog", int(m.group(1)))
    if HEX_RE.match(s):
        return ("analog", int(s, 16))
    if s in ("0", "1"):
        return ("digital", int(s))
    return ("serial", s)


def parse_signal_line(line: str) -> dict | None:
    s = line.strip().strip("\x00\x01\x02\x03\x04\x05\x06\x07")
    if not s:
        return None
    if any(s.startswith(p) for p in NOISE_PREFIXES):
        return None
    m = NUMERIC_SIG_RE.match(s)
    if m:
        sig_hex = m.group("sig")
        val_raw = m.group("val")
        signum = int(sig_hex, 16)
        vtype, vparsed = classify_value(val_raw)
        resolved_name = _HANDLE_TO_NAME.get(signum, sig_hex)
        # The "<ticks>:" prefix is the processor's tick counter, not wall-clock time.
        ticks_raw = m.group("ticks")
        return {
            "event": "signal",
            "ts_ms": None,
            "ts_ticks": int(ticks_raw) if ticks_raw else None,
            "wall": _now_iso(),
            "filtered": False,
            "name": resolved_name,
            "signum": signum,
            "slot": int(m.group("slot")),
            "type": vtype,
            "value": vparsed,
            "value_raw": val_raw,
        }
    m = SIG_LINE_RE.match(s)
    if not m:
        return None
    sig = m.group("sig").strip()
    val_raw = m.group("val")
    if not re.match(r"^[\w\[\]\$\.\-]+$", sig.replace(" ", "")):
        if "->" not in s or len(sig) > 80:
            return None
    vtype, vparsed = classify_value(val_raw)
    return {
        "event": "signal",
        "ts_ms": parse_ts_to_ms(m.group("ts") or ""),
        "wall": _now_iso(),
        "filtered": bool(m.group("lead_comment") or m.group("inner_comment")),
        "name": sig,
        "type": vtype,
        "value": vparsed,
        "value_raw": val_raw,
    }


class CtpClient:
    def __init__(
        self,
        host: str,
        port: int | None = None,
        password: str | None = None,
        username: str | None = None,
        debug_io: bool = False,
        transport: str = DEFAULT_TRANSPORT,
        known_hosts: str | Path | None = None,
        identity_file: str | Path | None = None,
        allow_insecure_legacy_tcp: bool = False,
        transcript: session_actor.Transcript | None = None,
        lease_dir: str | Path | None = None,
    ):
        self.host = host
        self.transport = transport
        if port is None:
            port = SSH_PORT if transport == "ssh" else CTP_PORT
        if username is None:
            username = "crestron"
        self.port = port
        self.username = username
        self.password = password
        self.known_hosts = known_hosts
        self.identity_file = identity_file
        self.allow_insecure_legacy_tcp = allow_insecure_legacy_tcp
        self.debug_io = debug_io
        self.transcript = transcript
        self.lease_dir = lease_dir
        self.session: session_actor.SessionActor | None = None

    @property
    def target(self) -> session_actor.TargetKey:
        return session_actor.TargetKey(self.host, self.port)

    @property
    def prompt(self) -> str | None:
        return self.session.prompt if self.session is not None else None

    def connect(self, timeout: float = 8.0) -> None:
        factory = self._transport_factory(timeout)
        self.session = session_actor.open_session(
            self.target,
            factory,
            operation=f"ctpdbg-{self.transport}",
            purpose="ctpdbg",
            lease_dir=self.lease_dir,
            transcript=self.transcript,
            event_predicate=lambda line: parse_signal_line(line) is not None,
        )
        if self.debug_io:
            sys.stderr.write(f"[handshake] prompt='{self.session.prompt}'\n")

    def _transport_factory(self, timeout: float):
        if self.transport == "ssh":
            return self._ssh_factory(timeout)
        if self.transport == "tcp":
            if not self.allow_insecure_legacy_tcp:
                raise RuntimeError(
                    "plain CTP is disabled; explicitly allow insecure legacy CTP"
                )
            if self.password is not None or self.identity_file is not None:
                raise RuntimeError("plain CTP must not receive credentials")
            host, port = self.host, self.port
            return lambda: session_transports.connect_tcp(host, port, timeout=timeout)
        raise ValueError(f"unknown transport {self.transport!r}")

    def _ssh_factory(self, timeout: float):
        return session_transports.validated_ssh_factory(
            self.host,
            self.port,
            username=self.username,
            password=self.password,
            known_hosts=self.known_hosts,
            identity_file=self.identity_file,
            timeout=timeout,
        )

    def close(self) -> None:
        """Closing releases the target lease even after a failed handshake."""

        if self.session is not None:
            self.session.close(reason="ctpdbg-close")
            self.session = None

    def _require_session(self) -> session_actor.SessionActor:
        if self.session is None:
            raise RuntimeError("not connected; call connect() first")
        return self.session

    def send_line(self, cmd: str) -> None:
        if self.debug_io:
            sys.stderr.write(f"--> {cmd!r}\n")
            sys.stderr.flush()
        self._require_session().send_line(cmd)

    def lines(self, timeout: float | None = None):
        """Yield asynchronous device lines; command replies never appear here."""

        for event in self._require_session().iter_events(timeout=timeout):
            yield event.text

    def run_command(
        self,
        cmd: str,
        timeout: float = DEFAULT_CMD_TIMEOUT,
        *,
        event_shaped_reply: bool = False,
    ) -> str:
        """A synchronous value read needs event_shaped_reply because its wire format matches an unsolicited event."""

        result = self._require_session().run_command(
            cmd, timeout=timeout, event_shaped_reply=event_shaped_reply
        )
        if self.debug_io:
            sys.stderr.write(f"<-- [{result.status}] {result.response!r}\n")
            sys.stderr.flush()
        return result.response


def cmd_console(client: CtpClient, args) -> int:
    sys.stderr.write(f"[ctpdbg] connected; prompt={client.prompt!r}. Ctrl-C to exit.\n")
    stop = threading.Event()
    heard = [time.monotonic()]

    def reader():
        for line in client.lines():
            if stop.is_set():
                return
            heard[0] = time.monotonic()
            print(line, flush=True)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    try:
        for line in sys.stdin:
            client.send_line(line.rstrip("\r\n"))
            heard[0] = time.monotonic()
        # Piped input ends before the processor has answered: wait for the console to go quiet.
        ended = time.monotonic()
        while (
            time.monotonic() - heard[0] < CONSOLE_QUIET_S
            and time.monotonic() - ended < CONSOLE_DRAIN_MAX_S
        ):
            time.sleep(0.05)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
    return 0


def cmd_discover(client: CtpClient, args) -> int:
    out = sys.stdout
    out.write(f"# ctpdbg discover -- prompt='{client.prompt}', host={args.host}\n")
    out.write(f"# captured {_now_iso()}\n\n")
    probes = [
        "ver",
        "appstat",
        "help all",
        "hidhelp",
        "hidhelp all",
        "dbgsignal ?",
        f"dbgsignal:{args.slot} ?",
        "setsignal ?",
        "usrout ?",
        "usrin ?",
        "userprgcmd ?",
        "splusdbgtx ?",
    ]
    for cmd in probes:
        out.write(f"\n>>> {cmd}\n")
        try:
            text = client.run_command(cmd, timeout=args.timeout)
        except Exception as e:
            text = f"<ctpdbg error: {e}>"
        out.write(text + "\n")
        out.flush()
    return 0


def _emit_jsonl(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


_UNRESOLVED_SIGNAL = (
    "ctpdbg: cannot resolve signal {signal!r}. Pass a numeric signum (0xNNNN or decimal), or "
    "name it and supply the running build's .sig with --signals-from.\n"
)


def _first_unresolved_signal(args) -> str | None:
    named = list(getattr(args, "signals", None) or []) if args.cmd == "watch" else []
    if args.cmd == "set":
        named = [args.signal]
    return next((token for token in named if resolve_signal(token) is None), None)


def cmd_watch(client: CtpClient, args) -> int:
    start_cmds: list[str] = []
    stop_cmds: list[str] = []
    if args.start_cmd:
        start_cmds = [args.start_cmd.format(slot=args.slot)]
    elif args.signals:
        for sig in args.signals:
            handle = resolve_signal(sig)
            if handle is None:
                sys.stderr.write(_UNRESOLVED_SIGNAL.format(signal=sig))
                return 2
            sig_token = f"0x{handle:04X}"
            start_cmds.append(args.add_cmd_format.format(slot=args.slot, sig=sig_token))
    else:
        start_cmds.append(args.enable_all_cmd.format(slot=args.slot))
    if args.stop_cmd:
        stop_cmds = [args.stop_cmd.format(slot=args.slot)]
    else:
        stop_cmds = [args.disable_cmd.format(slot=args.slot)]

    sys.stderr.write(f"[ctpdbg] watch starting on slot {args.slot}; prompt={client.prompt!r}\n")
    for c in start_cmds:
        sys.stderr.write(f"[ctpdbg] >> {c}\n")
        try:
            text = client.run_command(c, timeout=args.timeout)
            if text.strip():
                sys.stderr.write(f"[ctpdbg] {text.strip()}\n")
        except Exception as e:
            sys.stderr.write(f"[ctpdbg] start cmd failed: {e}\n")
            return 2
    sys.stderr.write("[ctpdbg] streaming events as JSONL; Ctrl-C to stop\n")

    started = time.monotonic()
    prompt_token = f"{client.prompt}>" if client.prompt else None
    try:
        for line in client.lines():
            if not line:
                continue
            sig = parse_signal_line(line)
            if sig:
                _emit_jsonl(sig)
                continue
            # Bare framing bytes and prompt echoes can appear between signal events.
            stripped = line.strip().strip("\x00\x01\x02\x03\x04\x05\x06\x07")
            if not stripped:
                continue
            if prompt_token and stripped == prompt_token:
                continue
            _emit_jsonl({
                "event": "console",
                "ts_ms": int((time.monotonic() - started) * 1000),
                "wall": _now_iso(),
                "text": line,
            })
    except KeyboardInterrupt:
        pass
    finally:
        for c in stop_cmds:
            try:
                client.run_command(c, timeout=args.timeout)
            except Exception:
                pass
    return 0


def cmd_set(client: CtpClient, args) -> int:
    handle = resolve_signal(args.signal)
    if handle is None:
        sys.stderr.write(_UNRESOLVED_SIGNAL.format(signal=args.signal))
        return 2
    if getattr(args, "symsetsig", False) or args.sig:
        target = resolve_symsetsig_target(client, handle, args.timeout)
        if target is None:
            sys.stderr.write(
                f"ctpdbg: cannot map {args.signal!r} ({handle}) to a "
                "SYMSETSIG runtime symbol/index from ISTAT SIG.\n"
            )
            return 2
        cmd = (
            f"SYMSETSIG:{args.slot} {target['runtime_sym']} "
            f"{target['index']} {args.value}"
        )
        sys.stderr.write(
            f"[ctpdbg] >> {cmd}    # resolved {args.signal!r} -> "
            f"sig {handle} via {target['path']}\n"
        )
        text = client.run_command(cmd, timeout=args.timeout)
        if text.strip():
            sys.stderr.write(text + "\n")
        return 0

    sig_token = f"0x{handle:04X}"
    cmd = args.cmd_format.format(slot=args.slot, sig=sig_token, val=args.value)
    sys.stderr.write(f"[ctpdbg] >> {cmd}    # resolved {args.signal!r} -> {sig_token}\n")

    # A pulse can revert before readback, so its transient value cannot be confirmed this way.
    if re.match(r"^[pP]\d+$", str(args.value).strip()):
        text = client.run_command(cmd, timeout=args.timeout)
        if text.strip():
            sys.stderr.write(text + "\n")
        return 0

    reread_cmd = f"dbgsignal:{args.slot} {sig_token} sync"
    result = client.session.run_verb(
        verb="ctpdbg.set",
        command=cmd,
        reread_command=reread_cmd,
        confirm=lambda sent, reread: _dbgsignal_sync_value(reread)
        == str(args.value).strip(),
        timeout=args.timeout,
    )
    if result.command_output.strip():
        sys.stderr.write(result.command_output + "\n")
    if not result.confirmed:
        sys.stderr.write(
            "ctpdbg: set not confirmed by an independent re-read "
            f"({reread_cmd!r} -> {result.reread_output.strip()!r})\n"
        )
        return 3
    return 0


def cmd_join(args) -> int:
    value_raw = str(args.value).strip().lower()
    pulse_ms = args.pulse_ms
    if value_raw.startswith("p"):
        value = True
        pulse_ms = int(value_raw[1:] or pulse_ms or 100)
    elif value_raw in ("1", "true", "on", "press"):
        value = True
    elif value_raw in ("0", "false", "off", "release"):
        value = False
    else:
        sys.stderr.write("ctpdbg: join value must be 0/1, on/off, press/release, or pMS\n")
        return 2

    port = args.cip_port
    if port is None:
        port = SECURE_CIP_PORT if args.secure else CIP_PORT
    try:
        handler, mode, flags = send_cip_digital_join(
            args.host,
            ipid=args.ipid,
            join=args.join,
            value=value,
            port=port,
            secure=args.secure,
            allow_insecure_legacy=not args.secure,
            tls_ca_file=args.tls_ca_file,
            tls_server_name=args.tls_server_name,
            timeout=args.timeout,
            pulse_ms=pulse_ms,
        )
    except Exception as e:
        sys.stderr.write(f"ctpdbg: CIP join send failed: {e}\n")
        return 1
    action = f"pulse {pulse_ms}ms" if pulse_ms is not None else ("press" if value else "release")
    sys.stderr.write(
        f"[ctpdbg] CIP IPID {args.ipid.upper()} join {args.join} {action} "
        f"accepted (handler={handler}, mode=0x{mode:02x}, flags=0x{flags:02x})\n"
    )
    return 0


def cmd_scenario(client: CtpClient, args) -> int:
    from simplwin_scenario.contract import ScenarioError, load_vendor_sig_contract
    from simplwin_scenario.document import load_scenario
    from simplwin_scenario.engine import run_scenario
    from simplwin_scenario.result import write_result

    if not args.source or not args.signals_from:
        sys.stderr.write(
            "ctpdbg: scenario requires --source, the locked .smw the running "
            "program was built from, and --signals-from, the .sig emitted with "
            "that build; a scenario names signals, and only the running build's "
            "table says which number a name has\n"
        )
        return 2
    try:
        scenario = load_scenario(args.scenario_file)
        contract = load_vendor_sig_contract(args.signals_from, args.source)
    except ScenarioError as exc:
        sys.stderr.write(f"ctpdbg: {exc}\n")
        if exc.code == "SCN-DOCUMENT-MALFORMED":
            sys.stderr.write(
                "ctpdbg: the old free-text scenario format is no longer "
                "interpreted here. Author a simplwin.typed-scenario/v1 document "
                "and check it with `simplwin scenario validate`.\n"
            )
        return 2
    if scenario.target.host != args.host:
        sys.stderr.write(
            f"ctpdbg: scenario {scenario.name} is bound to {scenario.target.host} "
            f"and cannot be run against {args.host}\n"
        )
        return 2

    try:
        result = run_scenario(
            client._require_session(), scenario, contract, command_timeout=args.timeout
        )
    except ScenarioError as exc:
        sys.stderr.write(f"ctpdbg: {exc}\n")
        return 2
    # Closing appends the final transcript record. Take the digest afterwards.
    client.close()
    if client.transcript is not None:
        result["session"]["transcript_sha256"] = client.transcript.content_sha256()
    if args.result:
        write_result(result, args.result)
    _emit_jsonl(result)
    return 0 if result["verdict"] == "passed" else 3


_ENV_SECRET_REF = re.compile(r"^env-dev:([A-Za-z_][A-Za-z0-9_]*)$")


def _password_from_secret_ref(reference: str | None) -> str | None:
    if reference is None:
        return None
    match = _ENV_SECRET_REF.fullmatch(reference)
    if match is None:
        raise ValueError(
            "ctpdbg currently supports only env-dev:NAME credential references"
        )
    value = os.environ.get(match.group(1))
    if (
        value is None
        or not value
        or len(value) > 4096
        or any(ch in value for ch in "\r\n\x00")
    ):
        raise ValueError("credential reference is unavailable or malformed")
    return value


def _add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--transport", choices=("ssh", "tcp"), default=DEFAULT_TRANSPORT,
                   help="ssh (default; auth-required path) or tcp (legacy plain CTP)")
    p.add_argument(
        "--allow-insecure-legacy-ctp",
        action="store_true",
        help="explicitly permit unauthenticated plaintext legacy CTP; credentials are forbidden",
    )
    p.add_argument("--port", type=int, default=None,
                   help="defaults: 22 for ssh, 41795 for tcp")
    p.add_argument("--username", default=None,
                   help="default: 'crestron'")
    p.add_argument(
        "--credential-ref",
        default=None,
        help="secret reference; current adapter accepts env-dev:NAME (never a password value)",
    )
    p.add_argument(
        "--known-hosts",
        default=None,
        help="dedicated pinned OpenSSH/Paramiko known_hosts file; mandatory for SSH",
    )
    p.add_argument(
        "--identity-file",
        default=None,
        help="private-key file; mutually exclusive with --credential-ref",
    )
    p.add_argument("--slot", type=int, default=1, help="SIMPL program slot (default 1)")
    p.add_argument("--signals-from", default=None,
                   help="the .sig emitted with the running build. Resolves signal "
                        "names to the signal numbers that build runs, for "
                        "watch/set/scenario. A .smw is refused: its source "
                        "handles need not match the running numbers.")
    p.add_argument("--symsetsig", action="store_true",
                   help="for `set`, send SYMSETSIG by mapping the resolved "
                        "signal through the live ISTAT SIG/PROG runtime tables")
    p.add_argument("--sig", default=None,
                   help="older spelling of --symsetsig; the path is not read")
    p.add_argument("--timeout", type=float, default=DEFAULT_CMD_TIMEOUT,
                   help="per-command timeout in seconds")
    p.add_argument("--debug-io", action="store_true", help="log all bytes to stderr")
    p.add_argument("--transcript", default=None,
                   help="write a content-bound session transcript (plus a .sha256 "
                        "sidecar) here; replay it with `simplwin session replay`")
    p.add_argument("--enable-all-cmd", default="dbgsignal:{slot} all on",
                   help="command to enable all-signal streaming")
    p.add_argument("--disable-cmd", default="dbgsignal:{slot} reset",
                   help="command to stop signal streaming")
    p.add_argument("--add-cmd-format", default="dbgsignal:{slot} {sig} on",
                   help="command to add one signal (signum) to the watched set")
    p.add_argument("--enable-cmd", default="dbgsignal:{slot} all on",
                   help="command to enable streaming for the watched set")
    p.add_argument("--cmd-format", default="setsignal:{slot} {sig} {val}",
                   help="signal-injection command format. {sig} is a signum "
                        "(hex 0x000B or decimal); for digital values use 0/1 "
                        "or pNN for an NN-ms pulse")
    p.add_argument("--start-cmd", default=None,
                   help="raw start command (overrides --enable*/-add*)")
    p.add_argument("--stop-cmd", default=None,
                   help="raw stop command (overrides --disable-cmd)")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    _add_common_args(common)

    p = argparse.ArgumentParser(
        prog="ctpdbg",
        description="Crestron CTP live-debug CLI (signal watch + stimulus).",
    )
    p.add_argument("host", help="processor IP or hostname")

    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("console", help="interactive REPL", parents=[common])
    c.set_defaults(func=cmd_console)

    d = sub.add_parser("discover", help="dump help and signal-debug command syntax", parents=[common])
    d.set_defaults(func=cmd_discover)

    w = sub.add_parser("watch", help="stream signal events as JSONL", parents=[common])
    w.add_argument("signals", nargs="*",
                   help="signal names to subscribe to (omit to watch all)")
    w.set_defaults(func=cmd_watch)

    s = sub.add_parser("set", help="inject one signal value", parents=[common])
    s.add_argument("signal")
    s.add_argument("value")
    s.set_defaults(func=cmd_set)

    j = sub.add_parser("join", help="send a normal-CIP digital join event")
    j.add_argument("ipid", help="8-bit IPID in hex, e.g. A1")
    j.add_argument("join", type=int, help="digital join number, 1-based")
    j.add_argument("value", help="0/1, on/off, press/release, or pMS pulse")
    j.add_argument("--cip-port", type=int, default=None,
                   help="default: 41796 for Secure CIP, or 41794 with --allow-insecure-legacy-cip")
    cip_mode = j.add_mutually_exclusive_group()
    cip_mode.add_argument(
        "--secure",
        dest="secure",
        action="store_true",
        help="use TLS-wrapped Secure CIP (the default; port 41796)",
    )
    cip_mode.add_argument(
        "--allow-insecure-legacy-cip",
        dest="secure",
        action="store_false",
        help="explicitly permit unauthenticated plaintext legacy CIP on port 41794",
    )
    j.set_defaults(secure=True)
    j.add_argument(
        "--tls-ca-file",
        default=None,
        help="trusted CA bundle; mandatory with --secure",
    )
    j.add_argument(
        "--tls-server-name",
        default=None,
        help="certificate DNS/IP identity; mandatory with --secure",
    )
    j.add_argument("--pulse-ms", type=int, default=None,
                   help="send the opposite value after this delay")
    j.add_argument("--timeout", type=float, default=DEFAULT_CMD_TIMEOUT,
                   help="connect/packet timeout in seconds")
    j.set_defaults(func=cmd_join, needs_ctp=False)

    sc = sub.add_parser(
        "scenario",
        help="run one simplwin.typed-scenario/v1 document through the product engine",
        parents=[common],
    )
    sc.add_argument("scenario_file")
    sc.add_argument(
        "--source",
        default=None,
        help="the locked .smw the running program was built from; mandatory, with --signals-from",
    )
    sc.add_argument(
        "--result", default=None, help="write the content-bound result document here"
    )
    sc.set_defaults(func=cmd_scenario)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not getattr(args, "needs_ctp", True):
        return args.func(args)
    if args.signals_from:
        try:
            n = load_signal_map(args.signals_from)
            sys.stderr.write(f"[ctpdbg] loaded {n} signals from {args.signals_from}\n")
        except Exception as e:
            sys.stderr.write(f"ctpdbg: failed to load signal map: {e}\n")
            return 1
    unresolved = _first_unresolved_signal(args)
    if unresolved is not None:
        sys.stderr.write(_UNRESOLVED_SIGNAL.format(signal=unresolved))
        return 2
    if args.transport == "tcp":
        if not args.allow_insecure_legacy_ctp:
            sys.stderr.write(
                "ctpdbg: plain CTP requires --allow-insecure-legacy-ctp\n"
            )
            return 1
        if args.credential_ref is not None or args.identity_file is not None:
            sys.stderr.write("ctpdbg: plaintext CTP must not receive credentials\n")
            return 1
    try:
        password = _password_from_secret_ref(args.credential_ref)
    except ValueError as exc:
        sys.stderr.write(f"ctpdbg: credential reference failed: {exc}\n")
        return 1
    if args.credential_ref is not None and args.identity_file is not None:
        sys.stderr.write(
            "ctpdbg: choose exactly one of --credential-ref or --identity-file\n"
        )
        return 1
    transcript = None
    if args.transcript:
        redactor = session_actor.Redactor()
        redactor.add(args.credential_ref or "credential", password)
        transcript = session_actor.new_transcript(
            session_actor.TargetKey(args.host, args.port),
            operation=f"ctpdbg-{args.cmd}",
            purpose="ctpdbg",
            redactor=redactor,
        )
    client = CtpClient(
        host=args.host, port=args.port,
        username=args.username, password=password,
        debug_io=args.debug_io, transport=args.transport,
        known_hosts=args.known_hosts, identity_file=args.identity_file,
        allow_insecure_legacy_tcp=args.allow_insecure_legacy_ctp,
        transcript=transcript,
    )
    try:
        client.connect(timeout=max(args.timeout, 5.0))
    except Exception as e:
        sys.stderr.write(f"ctpdbg: connect failed: {e}\n")
        client.close()
        return 1
    try:
        return args.func(client, args)
    finally:
        client.close()
        if transcript is not None and args.transcript:
            written = transcript.write(args.transcript)
            sys.stderr.write(f"[ctpdbg] transcript written: {written}\n")


if __name__ == "__main__":
    raise SystemExit(main())
