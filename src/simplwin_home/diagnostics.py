from __future__ import annotations

import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import threading
import time
from typing import Any, Callable

HOME_DIAGNOSTICS_SCHEMA = "simplwin.home-diagnostics-report/v1"
LOGIN_PATH = "/cws/api/login"
DEVICES_PATH = "/cws/api/devices"
ROOMS_PATH = "/cws/api/rooms"
AUTH_TOKEN_HEADER = "Crestron-RestAPI-AuthToken"
AUTH_KEY_HEADER = "Crestron-RestAPI-AuthKey"
DEFAULT_MAX_RESPONSE_BYTES = 1_000_000
MIN_MAX_RESPONSE_BYTES = 1024
MAX_MAX_RESPONSE_BYTES = 10_000_000
DEFAULT_DEADLINE_SECONDS = 30.0
MIN_DEADLINE_SECONDS = 5.0
MAX_DEADLINE_SECONDS = 300.0
MAX_CA_BYTES = 2 * 1024 * 1024
MAX_ITEMS_RECORDED = 2000
MAX_SOCKS_CREDENTIAL_BYTES = 255
NOT_CLAIMED = (
    "home-driver-runtime-health",
    "device-or-room-online-connection-status",
    "processor-appstat-as-driver-health",
    "driver-update-availability",
)
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,252})\Z")
_PROXY = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):([0-9]{1,5})\Z")
_SECRET_REF = re.compile(r"env-dev:([A-Za-z_][A-Za-z0-9_]*)\Z")
_AUTHKEY = re.compile(r"[\x21-\x7e]{1,256}\Z")
_DEVICE_FIELDS = ("id", "name", "type", "subType", "roomId")
_ROOM_FIELDS = ("id", "name")


class HomeDiagnosticsError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _ProxyError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _DeadlineExceeded(Exception):
    """The whole-probe wall-clock budget ran out."""


class _Deadline:
    def __init__(self, seconds: float, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._end = clock() + seconds
        self._bounds_operation = False

    def remaining(self) -> float:
        left = self._end - self._clock()
        if left <= 0:
            raise _DeadlineExceeded()
        return left

    def expired(self) -> bool:
        return self._end - self._clock() <= 0

    def op_timeout(self, timeout: float) -> float:
        left = self.remaining()
        self._bounds_operation = left <= timeout
        return min(timeout, left)

    def ended(self, exc: BaseException) -> bool:
        """A socket timer armed with the time left can fire a tick before the clock reaches the deadline."""
        return self.expired() or (self._bounds_operation and isinstance(exc, TimeoutError))


class _DeadlineSocket:
    """Rearm blocking calls against the shared deadline so a slowly streaming peer cannot extend the probe."""

    def __init__(self, sock: socket.socket, timeout: float, budget: _Deadline) -> None:
        self._sock = sock
        self._timeout = timeout
        self._budget = budget
        self._refs = 1

    def _arm(self) -> None:
        self._sock.settimeout(self._budget.op_timeout(self._timeout))

    def sendall(self, data: bytes) -> None:
        self._arm()
        self._sock.sendall(data)

    def recv(self, count: int) -> bytes:
        self._arm()
        return self._sock.recv(count)

    def recv_into(self, buffer: Any) -> int:
        self._arm()
        return self._sock.recv_into(buffer)

    def makefile(self, mode: str = "rb", *_args: Any, **_kwargs: Any) -> io.BufferedReader:
        if mode != "rb":
            raise ValueError("only binary reads are supported")
        self._refs += 1
        return io.BufferedReader(_DeadlineReader(self))

    def settimeout(self, _value: Any) -> None:
        """Ignored: the deadline, not the caller, sets each operation's timeout."""

    def close(self) -> None:
        self._refs -= 1
        if self._refs == 0:
            self._sock.close()


class _DeadlineReader(io.RawIOBase):
    def __init__(self, owner: _DeadlineSocket) -> None:
        super().__init__()
        self._owner: _DeadlineSocket | None = owner

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if self._owner is None:
            raise ValueError("read from a closed response stream")
        return self._owner.recv_into(buffer)

    def close(self) -> None:
        owner, self._owner = self._owner, None
        super().close()
        if owner is not None:
            owner.close()


class _TransportFailure(Exception):
    def __init__(self, connected_ok: bool, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.connected_ok = connected_ok
        self.cause = cause


def _validate_host(value: object, label: str) -> str:
    if not isinstance(value, str) or not _HOST.fullmatch(value) or ".." in value:
        raise HomeDiagnosticsError("target_invalid", f"{label} must be a bounded hostname or address")
    return value


def _validate_port(port: object) -> int:
    if type(port) is not int or not 1 <= port <= 65535:
        raise HomeDiagnosticsError("target_invalid", "port must be from 1 to 65535")
    return port


def _validate_proxy(proxy: object) -> tuple[str, int] | None:
    if proxy is None:
        return None
    match = _PROXY.fullmatch(proxy) if isinstance(proxy, str) else None
    if match is None:
        raise HomeDiagnosticsError("proxy_invalid", "proxy must be host:port")
    host, port_text = match.groups()
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise HomeDiagnosticsError("proxy_invalid", "proxy port must be from 1 to 65535")
    return host, port


def _validate_proxy_credentials(
    proxy: tuple[str, int] | None, username: object, password_ref: object,
) -> tuple[str, str] | None:
    if username is None and password_ref is None:
        return None
    if proxy is None:
        raise HomeDiagnosticsError("proxy_invalid", "proxy credentials require --proxy")
    if username is None or password_ref is None:
        raise HomeDiagnosticsError("proxy_invalid", "proxy_username and proxy_password_ref must be given together")
    if not isinstance(username, str) or any(char in username for char in "\r\n\x00"):
        raise HomeDiagnosticsError("proxy_invalid", "proxy_username must not contain control characters")
    if not 1 <= len(username.encode("utf-8")) <= MAX_SOCKS_CREDENTIAL_BYTES:
        raise HomeDiagnosticsError("proxy_invalid", "proxy_username must be 1-255 UTF-8 bytes")
    password = _secret(password_ref, "proxy password")
    if len(password.encode("utf-8")) > MAX_SOCKS_CREDENTIAL_BYTES:
        raise HomeDiagnosticsError("proxy_invalid", "proxy password must be at most 255 UTF-8 bytes")
    return username, password


def _validate_timeout(timeout: object) -> float:
    if type(timeout) not in (int, float) or not 1 <= timeout <= 60:
        raise HomeDiagnosticsError("bound_invalid", "timeout must be from 1 to 60 seconds")
    return float(timeout)


def _validate_deadline(deadline: object) -> float:
    if type(deadline) not in (int, float) or not MIN_DEADLINE_SECONDS <= deadline <= MAX_DEADLINE_SECONDS:
        raise HomeDiagnosticsError(
            "bound_invalid", f"deadline_seconds must be from {MIN_DEADLINE_SECONDS} to {MAX_DEADLINE_SECONDS}",
        )
    return float(deadline)


def _validate_max_bytes(value: object) -> int:
    if type(value) is not int or not MIN_MAX_RESPONSE_BYTES <= value <= MAX_MAX_RESPONSE_BYTES:
        raise HomeDiagnosticsError(
            "bound_invalid",
            f"max_response_bytes must be from {MIN_MAX_RESPONSE_BYTES} to {MAX_MAX_RESPONSE_BYTES}",
        )
    return value


def _read_ca_file(path: str | Path | None) -> str | None:
    if path is None:
        return None
    candidate = Path(path).expanduser().absolute()
    try:
        info = candidate.lstat()
    except OSError as exc:
        raise HomeDiagnosticsError("ca_file_invalid", "ca_file is unavailable") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CA_BYTES:
        raise HomeDiagnosticsError("ca_file_invalid", "ca_file must be a bounded regular non-symlink file")
    return str(candidate)


def _secret(reference: object, label: str) -> str:
    match = _SECRET_REF.fullmatch(reference) if isinstance(reference, str) else None
    if match is None:
        raise HomeDiagnosticsError("credential_invalid", f"{label} must be an env-dev:NAME reference")
    value = os.environ.get(match.group(1))
    if not value or len(value) > 4096 or any(char in value for char in "\r\n\x00"):
        raise HomeDiagnosticsError("credential_invalid", f"{label} reference is unavailable or malformed")
    return value


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    got = 0
    while got < count:
        chunk = sock.recv(count - got)
        if not chunk:
            raise _ProxyError("proxy_closed", "SOCKS5 proxy closed the connection")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


_SOCKS5_REPLY_CODES = {
    0x01: "general_failure",
    0x02: "not_allowed",
    0x03: "network_unreachable",
    0x04: "host_unreachable",
    0x05: "connection_refused",
    0x06: "ttl_expired",
    0x07: "command_not_supported",
    0x08: "address_type_not_supported",
}


def _socks5_userpass_auth(sock: socket.socket, username: str, password: str) -> None:
    uname = username.encode("utf-8")
    passwd = password.encode("utf-8")
    sock.sendall(bytes([0x01, len(uname)]) + uname + bytes([len(passwd)]) + passwd)
    reply = _recv_exact(sock, 2)
    if reply[0] != 0x01:
        raise _ProxyError("proxy_protocol", "SOCKS5 proxy sent an unexpected auth reply")
    if reply[1] != 0x00:
        raise _ProxyError("proxy_auth_rejected", "SOCKS5 proxy rejected the username/password")


def _resolve(host: str, port: int, budget: _Deadline) -> list[tuple[Any, ...]]:
    """System DNS lookup cannot be cancelled, so a timed-out daemon lookup may outlive the probe."""

    outcome: list[Any] = []

    def lookup() -> None:
        try:
            outcome.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError as exc:
            outcome.append(exc)

    thread = threading.Thread(target=lookup, name="home-diagnostics-resolve", daemon=True)
    thread.start()
    thread.join(budget.remaining())
    if not outcome:
        raise _DeadlineExceeded()
    if isinstance(outcome[0], OSError):
        raise outcome[0]
    return outcome[0]


def _open_tcp(host: str, port: int, timeout: float, budget: _Deadline) -> socket.socket:
    error: OSError | None = None
    for family, kind, proto, _name, address in _resolve(host, port, budget):
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(budget.op_timeout(timeout))
            sock.connect(address)
            return sock
        except OSError as exc:
            sock.close()
            error = exc
        except BaseException:
            sock.close()
            raise
    raise error if error is not None else OSError("no address resolved")


def _socks5_connect(
    sock: _DeadlineSocket, target_host: str, target_port: int, *,
    username: str | None, password: str | None,
) -> None:
    """Offer only username/password authentication when the caller specifies it."""

    method = 0x02 if username is not None else 0x00
    sock.sendall(bytes([0x05, 0x01, method]))
    greeting = _recv_exact(sock, 2)
    if greeting[0] != 0x05:
        raise _ProxyError("proxy_protocol", "SOCKS5 proxy sent an unexpected greeting")
    if greeting[1] != method:
        code = "proxy_auth_rejected" if username is not None else "proxy_auth_required"
        raise _ProxyError(code, "SOCKS5 proxy did not accept the requested authentication method")
    if username is not None:
        _socks5_userpass_auth(sock, username, password)  # type: ignore[arg-type]
    name = target_host.encode("ascii")
    if not 1 <= len(name) <= 255:
        raise _ProxyError("proxy_target_invalid", "target host name is unbounded for SOCKS5")
    request = b"\x05\x01\x00\x03" + bytes([len(name)]) + name + target_port.to_bytes(2, "big")
    sock.sendall(request)
    header = _recv_exact(sock, 4)
    if header[0] != 0x05:
        raise _ProxyError("proxy_protocol", "SOCKS5 proxy sent an unexpected reply")
    if header[1] != 0x00:
        code = _SOCKS5_REPLY_CODES.get(header[1], "unknown_error")
        raise _ProxyError(f"proxy_{code}", f"SOCKS5 proxy refused the connection (0x{header[1]:02x})")
    atyp = header[3]
    if atyp == 0x01:
        _recv_exact(sock, 4 + 2)
    elif atyp == 0x03:
        length = _recv_exact(sock, 1)[0]
        _recv_exact(sock, length + 2)
    elif atyp == 0x04:
        _recv_exact(sock, 16 + 2)
    else:
        raise _ProxyError("proxy_protocol", "SOCKS5 proxy reply has an unsupported address type")


def _tls_wrap(sock: socket.socket, server_hostname: str, ca_file: str | None, timeout: float) -> ssl.SSLSocket:
    context = ssl.create_default_context(cafile=ca_file)
    sock.settimeout(timeout)
    return context.wrap_socket(sock, server_hostname=server_hostname)


def _real_connect_socket(
    host: str, port: int, *, proxy: tuple[str, int] | None, proxy_credentials: tuple[str, str] | None,
    ca_file: str | None, tls_server_name: str, timeout: float, budget: _Deadline,
) -> Callable[[], _DeadlineSocket]:
    def connect() -> _DeadlineSocket:
        raw = _open_tcp(*(proxy or (host, port)), timeout, budget)
        try:
            if proxy is not None:
                username, password = proxy_credentials if proxy_credentials is not None else (None, None)
                _socks5_connect(
                    _DeadlineSocket(raw, timeout, budget), host, port, username=username, password=password,
                )
            wrapped = _tls_wrap(raw, tls_server_name, ca_file, budget.op_timeout(timeout))
        except BaseException:
            raw.close()
            raise
        return _DeadlineSocket(wrapped, timeout, budget)

    return connect


class _BoundConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, *, connect_socket: Callable[[], Any], timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._connect_socket = connect_socket
        self.connected_ok = False

    def connect(self) -> None:
        self.sock = self._connect_socket()
        self.connected_ok = True


def _get(
    connect_socket: Callable[[], Any], host: str, port: int, path: str, headers: dict[str, str], *,
    timeout: float, budget: _Deadline, max_response_bytes: int,
) -> tuple[int, dict[str, str], bytes, bool]:
    conn = _BoundConnection(host, port, connect_socket=connect_socket, timeout=budget.op_timeout(timeout))
    response: http.client.HTTPResponse | None = None
    try:
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        conn.putheader("Accept", "application/json")
        conn.putheader("Connection", "close")
        for key, value in headers.items():
            conn.putheader(key, value)
        conn.endheaders()
        response = conn.getresponse()
        body = response.read(max_response_bytes + 1)
        truncated = len(body) > max_response_bytes
        if truncated:
            body = body[:max_response_bytes]
        return response.status, dict(response.getheaders()), body, truncated
    except (KeyboardInterrupt, SystemExit, GeneratorExit):
        raise
    except BaseException as exc:  # noqa: BLE001 - classified by the caller, never echoed raw
        expired = isinstance(exc, _DeadlineExceeded) or (isinstance(exc, (TimeoutError, OSError)) and budget.ended(exc))
        raise _TransportFailure(conn.connected_ok, _DeadlineExceeded() if expired else exc) from exc
    finally:
        if response is not None:
            response.close()
        conn.close()


def _classify_transport_failure(failure: _TransportFailure) -> str:
    cause = failure.cause
    if isinstance(cause, _DeadlineExceeded):
        return "reachable" if failure.connected_ok else "deadline_exceeded"
    if isinstance(cause, _ProxyError):
        return "proxy_failed"
    if isinstance(cause, ssl.SSLCertVerificationError):
        return "tls_untrusted"
    if isinstance(cause, ssl.SSLError):
        return "tls_failed"
    if isinstance(cause, TimeoutError):
        return "timeout"
    if isinstance(cause, http.client.HTTPException):
        return "reachable" if failure.connected_ok else "unreachable"
    return "unreachable"


def _failure_code(failure: _TransportFailure) -> str:
    cause = failure.cause
    if isinstance(cause, _DeadlineExceeded):
        return "deadline_exceeded"
    if isinstance(cause, _ProxyError):
        return cause.code
    return f"transport_{type(cause).__name__.lower()}"


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _parse_json(body: bytes) -> Any | None:
    try:
        return json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None


def _extract_authkey(document: Any) -> str | None:
    if not isinstance(document, dict):
        return None
    matches = [value for key, value in document.items() if isinstance(key, str) and key.lower() == "authkey"]
    if len(matches) != 1:
        return None
    value = matches[0]
    if not isinstance(value, str) or not _AUTHKEY.fullmatch(value):
        return None
    return value


def _required_scalars_present(item: dict[str, Any], kind: str) -> bool:
    item_id = item.get("id")
    if not isinstance(item_id, int) or isinstance(item_id, bool):
        return False
    name = item.get("name")
    if not isinstance(name, str) or not name or len(name) > 256:
        return False
    if kind == "devices" and "type" in item:
        device_type = item["type"]
        if not isinstance(device_type, str) or not device_type or len(device_type) > 256:
            return False
    return True


def _extract_list(document: Any, key: str) -> list[dict[str, Any]] | None:
    if not isinstance(document, dict):
        return None
    candidate = document.get(key)
    if not isinstance(candidate, list) or not all(isinstance(item, dict) for item in candidate):
        return None
    if not all(_required_scalars_present(item, key) for item in candidate):
        return None
    return candidate


def _bounded_scalar(value: Any) -> Any:
    if isinstance(value, str):
        return value if len(value) <= 256 else value[:256]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return None


def _summarize_items(items: list[dict[str, Any]], kind: str) -> tuple[list[dict[str, Any]], bool, int | None]:
    fields = _DEVICE_FIELDS if kind == "devices" else _ROOM_FIELDS
    truncated = len(items) > MAX_ITEMS_RECORDED
    summarized = [{field: _bounded_scalar(item.get(field)) for field in fields} for item in items[:MAX_ITEMS_RECORDED]]
    type_unknown_count = sum(1 for item in summarized if item.get("type") is None) if kind == "devices" else None
    return summarized, truncated, type_unknown_count


def _empty_inventory() -> dict[str, Any]:
    return {
        "outcome": "not-attempted", "http_status": None, "count": None, "items": None,
        "items_truncated": False, "type_unknown_count": None,
    }


def _fetch_inventory(
    connect_socket: Callable[[], Any], host: str, port: int, path: str, authkey: str, kind: str, *,
    timeout: float, budget: _Deadline, max_response_bytes: int, step: Callable[[str, str], None],
) -> dict[str, Any]:
    result = _empty_inventory()
    try:
        status, _headers, body, truncated = _get(
            connect_socket, host, port, path, {AUTH_KEY_HEADER: authkey},
            timeout=timeout, budget=budget, max_response_bytes=max_response_bytes,
        )
    except _TransportFailure as failure:
        if isinstance(failure.cause, _DeadlineExceeded):
            result["outcome"] = "deadline_exceeded"
            step(kind, "deadline")
        else:
            result["outcome"] = "transport_failed"
            step(kind, "transport-failed")
        return result
    result["http_status"] = status
    if truncated:
        result["outcome"] = "size_limit"
        step(kind, "size-limit")
        return result
    if status in (401, 511):
        result["outcome"] = "unauthorized"
        step(kind, f"http-{status}")
        return result
    if status != 200:
        result["outcome"] = "unexpected_status"
        step(kind, f"http-{status}")
        return result
    document = _parse_json(body)
    if document is None:
        result["outcome"] = "malformed_response"
        step(kind, "not-json")
        return result
    items = _extract_list(document, kind)
    if items is None:
        result["outcome"] = "unexpected_shape"
        step(kind, "unexpected-shape")
        return result
    summarized, items_truncated, type_unknown_count = _summarize_items(items, kind)
    result["outcome"] = "ok"
    result["count"] = len(items)
    result["items"] = summarized
    result["items_truncated"] = items_truncated
    result["type_unknown_count"] = type_unknown_count
    step(kind, "ok" if not type_unknown_count else "ok-missing-type-metadata")
    return result


def _redact(value: Any, *secrets: str) -> None:
    live = [secret for secret in secrets if secret]
    if not live:
        return
    if isinstance(value, dict):
        for key, item in list(value.items()):
            if isinstance(item, str):
                for secret in live:
                    item = item.replace(secret, "[REDACTED]")
                value[key] = item
            else:
                _redact(item, *live)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str):
                for secret in live:
                    item = item.replace(secret, "[REDACTED]")
                value[index] = item
            else:
                _redact(item, *live)


def probe_home_rest(
    host: str,
    *,
    port: int = 443,
    auth_token_ref: str,
    proxy: str | None = None,
    proxy_username: str | None = None,
    proxy_password_ref: str | None = None,
    ca_file: str | Path | None = None,
    tls_server_name: str | None = None,
    timeout: float = 10.0,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    connect_socket_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    host = _validate_host(host, "host")
    port = _validate_port(port)
    proxy_target = _validate_proxy(proxy)
    proxy_credentials = _validate_proxy_credentials(proxy_target, proxy_username, proxy_password_ref)
    timeout = _validate_timeout(timeout)
    deadline_seconds = _validate_deadline(deadline_seconds)
    max_response_bytes = _validate_max_bytes(max_response_bytes)
    ca_path = _read_ca_file(ca_file)
    server_name = _validate_host(tls_server_name, "tls_server_name") if tls_server_name is not None else host
    token = _secret(auth_token_ref, "auth token")

    report: dict[str, Any] = {
        "schema_version": HOME_DIAGNOSTICS_SCHEMA,
        "target": {
            "host": host,
            "port": port,
            "via_proxy": proxy_target is not None,
            "proxy_authenticated": proxy_credentials is not None,
            "tls_server_name": server_name,
            "tls_trust": "pinned-ca-file" if ca_path else "system",
        },
        "status": "error",
        "failure": None,
        "reachability": "unknown",
        "authentication": "not-attempted",
        "devices": _empty_inventory(),
        "rooms": _empty_inventory(),
        "steps": [],
        "not_claimed": list(NOT_CLAIMED),
    }
    steps: list[dict[str, str]] = report["steps"]

    def step(name: str, outcome: str) -> None:
        steps.append({"step": name, "outcome": outcome})

    budget = _Deadline(deadline_seconds)
    factory = connect_socket_factory or _real_connect_socket(
        host, port, proxy=proxy_target, proxy_credentials=proxy_credentials,
        ca_file=ca_path, tls_server_name=server_name, timeout=timeout, budget=budget,
    )

    try:
        status, _headers, body, truncated = _get(
            factory, host, port, LOGIN_PATH, {AUTH_TOKEN_HEADER: token},
            timeout=timeout, budget=budget, max_response_bytes=max_response_bytes,
        )
    except _TransportFailure as failure:
        report["reachability"] = _classify_transport_failure(failure)
        report["failure"] = _failure_code(failure)
        report["authentication"] = "deadline_exceeded" if isinstance(failure.cause, _DeadlineExceeded) else "not-attempted"
        report["status"] = "error"
        step("login", "deadline" if isinstance(failure.cause, _DeadlineExceeded) else "transport-failed")
        _redact(report, token)
        return report

    report["reachability"] = "reachable"
    step("connect", "ok")

    if truncated:
        report["authentication"] = "size_limit"
        report["status"] = "size_limit"
        report["failure"] = "login_response_too_large"
        step("login", "size-limit")
        _redact(report, token)
        return report

    if status in (401, 403, 511):
        report["authentication"] = "rejected"
        report["status"] = "error"
        report["failure"] = f"login_http_{status}"
        step("login", f"http-{status}")
        _redact(report, token)
        return report

    if status != 200:
        report["authentication"] = "unexpected_status"
        report["status"] = "error"
        report["failure"] = f"login_http_{status}"
        step("login", f"http-{status}")
        _redact(report, token)
        return report

    document = _parse_json(body)
    if document is None:
        report["authentication"] = "malformed_response"
        report["status"] = "malformed"
        report["failure"] = "login_body_not_json"
        step("login", "not-json")
        _redact(report, token)
        return report

    authkey = _extract_authkey(document)
    if authkey is None:
        report["authentication"] = "unexpected_shape"
        report["status"] = "malformed"
        report["failure"] = "login_shape_unexpected"
        step("login", "unexpected-shape")
        _redact(report, token)
        return report

    report["authentication"] = "authenticated"
    step("login", "ok")

    devices = _fetch_inventory(
        factory, host, port, DEVICES_PATH, authkey, "devices",
        timeout=timeout, budget=budget, max_response_bytes=max_response_bytes, step=step,
    )
    rooms = _fetch_inventory(
        factory, host, port, ROOMS_PATH, authkey, "rooms",
        timeout=timeout, budget=budget, max_response_bytes=max_response_bytes, step=step,
    )
    report["devices"] = devices
    report["rooms"] = rooms

    if devices["outcome"] == "ok" and rooms["outcome"] == "ok":
        report["status"] = "ok"
    elif devices["outcome"] == "size_limit" or rooms["outcome"] == "size_limit":
        report["status"] = "size_limit"
        report["failure"] = "inventory_response_too_large"
    else:
        report["status"] = "partial"
        report["failure"] = "inventory_incomplete"

    _redact(report, token, authkey)
    return report
