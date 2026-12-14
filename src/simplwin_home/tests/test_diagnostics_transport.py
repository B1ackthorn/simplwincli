from __future__ import annotations

import datetime
import json
import socket
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest
import ssl as ssl_module

from simplwin_home import diagnostics
from simplwin_home.diagnostics import _recv_exact, probe_home_rest

HOST = "127.0.0.1"
TLS_NAME = "diagnostics-fixture.invalid"
TOKEN_SECRET = "fixture-web-api-token-0123456789"


def _self_signed_cert(hostname: str) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _http_response(body: bytes, *, status: int = 200) -> bytes:
    return (
        f"HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode() + body


class _TlsServer:
    def __init__(self, cert_pem: bytes, key_pem: bytes, handler) -> None:
        context = ssl_module.SSLContext(ssl_module.PROTOCOL_TLS_SERVER)
        import tempfile
        import os

        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            os.write(fd, cert_pem + key_pem)
            os.close(fd)
            context.load_cert_chain(path)
        finally:
            os.unlink(path)
        self._context = context
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((HOST, 0))
        self._sock.listen(4)
        self.port = self._sock.getsockname()[1]
        self.server_saw_clean_close = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(10)
        try:
            raw, _ = self._sock.accept()
        except OSError:
            return
        # One connection only, so further attempts fail fast instead of hanging in the accept backlog.
        try:
            self._sock.close()
        except OSError:
            pass
        try:
            tls = self._context.wrap_socket(raw, server_side=True)
        except OSError:
            self.server_saw_clean_close = True
            return
        try:
            tls.settimeout(10)
            request = b""
            while b"\r\n\r\n" not in request:
                chunk = tls.recv(4096)
                if not chunk:
                    return
                request += chunk
            self._handler(tls)
        except OSError:
            pass
        finally:
            try:
                tls.close()
            except OSError:
                pass
            self.server_saw_clean_close = True

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=5)


@pytest.fixture(autouse=True)
def _short_deadline_floor(monkeypatch) -> None:
    monkeypatch.setattr(diagnostics, "MIN_DEADLINE_SECONDS", 1.0)


def _run(monkeypatch, *, host: str, **kwargs) -> dict:
    monkeypatch.setenv("HOME_DIAG_TOKEN", TOKEN_SECRET)
    return probe_home_rest(host, auth_token_ref="env-dev:HOME_DIAG_TOKEN", **kwargs)




def test_tls_rejects_an_untrusted_self_signed_certificate(monkeypatch) -> None:
    cert_pem, key_pem = _self_signed_cert(TLS_NAME)
    server = _TlsServer(cert_pem, key_pem, handler=lambda tls: tls.sendall(_http_response(b"{}")))
    try:
        report = _run(monkeypatch, host=HOST, port=server.port, tls_server_name=TLS_NAME, timeout=5)
    finally:
        server.close()
    assert report["reachability"] == "tls_untrusted"
    assert report["status"] == "error"
    assert server.server_saw_clean_close


def test_tls_succeeds_end_to_end_with_a_pinned_ca_file(monkeypatch, tmp_path) -> None:
    cert_pem, key_pem = _self_signed_cert(TLS_NAME)
    login_body = json.dumps({"version": "2.0", "AuthKey": "fixture-authkey-value"}).encode()
    server = _TlsServer(cert_pem, key_pem, handler=lambda tls: tls.sendall(_http_response(login_body)))
    ca_file = tmp_path / "pinned-ca.pem"
    ca_file.write_bytes(cert_pem)
    try:
        report = _run(
            monkeypatch, host=HOST, port=server.port, tls_server_name=TLS_NAME,
            ca_file=ca_file, timeout=5,
        )
    finally:
        server.close()
    assert report["reachability"] == "reachable"
    assert report["authentication"] == "authenticated"
    assert report["target"]["tls_trust"] == "pinned-ca-file"




class _Socks5Server:
    def __init__(self, *, username: str, password: str, accept: bool, upstream_port: int) -> None:
        self._username = username
        self._password = password
        self._accept = accept
        self._upstream_port = upstream_port
        self.negotiated_ok = False
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((HOST, 0))
        self._sock.listen(4)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(10)
        try:
            client, _ = self._sock.accept()
        except OSError:
            return
        try:
            self._sock.close()
        except OSError:
            pass
        client.settimeout(10)
        try:
            greeting = _recv_exact(client, 2)
            methods = _recv_exact(client, greeting[1])
            if 0x02 not in methods:
                client.sendall(bytes([0x05, 0xFF]))
                return
            client.sendall(bytes([0x05, 0x02]))
            header = _recv_exact(client, 2)
            uname = _recv_exact(client, header[1])
            plen = _recv_exact(client, 1)[0]
            passwd = _recv_exact(client, plen)
            ok = self._accept and uname == self._username.encode() and passwd == self._password.encode()
            client.sendall(bytes([0x01, 0x00 if ok else 0x01]))
            if not ok:
                return
            self.negotiated_ok = True
            header = _recv_exact(client, 4)
            atyp = header[3]
            if atyp == 0x03:
                length = _recv_exact(client, 1)[0]
                _recv_exact(client, length)
            elif atyp == 0x01:
                _recv_exact(client, 4)
            else:
                return
            _recv_exact(client, 2)
            upstream = socket.create_connection((HOST, self._upstream_port), timeout=10)
            client.sendall(bytes([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]))
            pumps = [
                threading.Thread(target=self._pump, args=(src, dst), daemon=True)
                for src, dst in ((client, upstream), (upstream, client))
            ]
            for pump in pumps:
                pump.start()
            for pump in pumps:
                pump.join(timeout=3)
        except OSError:
            pass

    @staticmethod
    def _pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            src.settimeout(5)
            while True:
                chunk = src.recv(4096)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=5)


def test_socks5_userpass_negotiation_succeeds_end_to_end(monkeypatch, tmp_path) -> None:
    cert_pem, key_pem = _self_signed_cert(TLS_NAME)
    login_body = json.dumps({"version": "2.0", "AuthKey": "fixture-authkey-value"}).encode()
    upstream = _TlsServer(cert_pem, key_pem, handler=lambda tls: tls.sendall(_http_response(login_body)))
    proxy = _Socks5Server(username="SITE-NODE", password="x", accept=True, upstream_port=upstream.port)
    ca_file = tmp_path / "pinned-ca.pem"
    ca_file.write_bytes(cert_pem)
    monkeypatch.setenv("HOME_DIAG_PROXY_PW", "x")
    try:
        report = _run(
            monkeypatch, host=HOST, port=upstream.port, tls_server_name=TLS_NAME, ca_file=ca_file,
            proxy=f"{HOST}:{proxy.port}", proxy_username="SITE-NODE",
            proxy_password_ref="env-dev:HOME_DIAG_PROXY_PW", timeout=5,
        )
    finally:
        proxy.close()
        upstream.close()
    assert proxy.negotiated_ok
    assert report["reachability"] == "reachable"
    assert report["authentication"] == "authenticated"
    assert report["target"]["proxy_authenticated"] is True


def test_socks5_userpass_negotiation_is_rejected(monkeypatch) -> None:
    proxy = _Socks5Server(username="SITE-NODE", password="x", accept=False, upstream_port=1)
    monkeypatch.setenv("HOME_DIAG_PROXY_PW", "wrong-password")
    try:
        report = _run(
            monkeypatch, host="192.0.2.1", port=443,
            proxy=f"{HOST}:{proxy.port}", proxy_username="SITE-NODE",
            proxy_password_ref="env-dev:HOME_DIAG_PROXY_PW", timeout=5,
        )
    finally:
        proxy.close()
    assert report["reachability"] == "proxy_failed"
    assert report["failure"] == "proxy_auth_rejected"
    assert not proxy.negotiated_ok




def test_deadline_aborts_a_slow_trickling_response(monkeypatch, tmp_path) -> None:
    cert_pem, key_pem = _self_signed_cert(TLS_NAME)
    ca_file = tmp_path / "pinned-ca.pem"
    ca_file.write_bytes(cert_pem)

    def trickle(tls) -> None:
        body = json.dumps({"version": "2.0", "AuthKey": "fixture-authkey-value"}).encode()
        header = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        tls.sendall(header)
        for offset in range(min(len(body), 12)):
            time.sleep(0.2)
            try:
                tls.sendall(body[offset:offset + 1])
            except OSError:
                return

    server = _TlsServer(cert_pem, key_pem, handler=trickle)
    try:
        started = time.monotonic()
        report = _run(
            monkeypatch, host=HOST, port=server.port, tls_server_name=TLS_NAME, ca_file=ca_file,
            timeout=10, deadline_seconds=1,
        )
        elapsed = time.monotonic() - started
    finally:
        server.close()
    assert report["status"] == "error"
    assert report["failure"] == "deadline_exceeded"
    assert elapsed < 3


def test_a_timer_armed_with_the_time_left_ends_the_deadline_when_it_fires_early() -> None:
    now = [0.0]
    budget = diagnostics._Deadline(1, clock=lambda: now[0])
    assert budget.op_timeout(10) == 1
    now[0] = 0.999
    assert not budget.expired()
    assert budget.ended(TimeoutError())
    assert not budget.ended(ConnectionResetError())
    assert budget.op_timeout(0.0005) == 0.0005
    assert not budget.ended(TimeoutError())
    now[0] = 1.0
    assert budget.ended(ConnectionResetError())


DEADLINE = 1
DEADLINE_MARGIN = 0.75


def _trickle_send(sock, data: bytes, interval: float = 0.06) -> None:
    for offset in range(len(data)):
        time.sleep(interval)
        try:
            sock.sendall(data[offset:offset + 1])
        except OSError:
            return


def _assert_bounded(report: dict, elapsed: float) -> None:
    assert report["failure"] == "deadline_exceeded"
    assert report["status"] == "error"
    assert elapsed < DEADLINE + DEADLINE_MARGIN, elapsed


def test_deadline_bounds_a_connection_close_body_trickle(monkeypatch, tmp_path) -> None:
    cert_pem, key_pem = _self_signed_cert(TLS_NAME)
    ca_file = tmp_path / "pinned-ca.pem"
    ca_file.write_bytes(cert_pem)
    body = b" " * 60 + json.dumps({"version": "2.0", "AuthKey": "fixture-authkey-value"}).encode()

    def trickle(tls) -> None:
        tls.sendall(f"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {len(body)}\r\n\r\n".encode())
        _trickle_send(tls, body)

    server = _TlsServer(cert_pem, key_pem, handler=trickle)
    try:
        started = time.monotonic()
        report = _run(
            monkeypatch, host=HOST, port=server.port, tls_server_name=TLS_NAME, ca_file=ca_file,
            timeout=10, deadline_seconds=DEADLINE,
        )
        elapsed = time.monotonic() - started
    finally:
        server.close()
    _assert_bounded(report, elapsed)
    assert report["reachability"] == "reachable"
    assert report["authentication"] == "deadline_exceeded"


def test_deadline_bounds_a_trickling_socks5_negotiation(monkeypatch) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind((HOST, 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve() -> None:
        listener.settimeout(10)
        try:
            client, _ = listener.accept()
        except OSError:
            return
        with client:
            client.settimeout(10)
            try:
                _recv_exact(client, 3)
                _trickle_send(client, bytes([0x05, 0x02]), interval=0.25)
                header = _recv_exact(client, 2)
                _recv_exact(client, header[1])
                _recv_exact(client, _recv_exact(client, 1)[0])
                _trickle_send(client, bytes([0x01, 0x00]), interval=0.25)
                _recv_exact(client, 5)
                _trickle_send(client, bytes([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]), interval=0.25)
            except Exception:  # noqa: BLE001 - the client aborting mid-handshake is the point
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.setenv("HOME_DIAG_PROXY_PW", "x")
    try:
        started = time.monotonic()
        report = _run(
            monkeypatch, host="192.0.2.1", port=443, proxy=f"{HOST}:{port}", proxy_username="SITE-NODE",
            proxy_password_ref="env-dev:HOME_DIAG_PROXY_PW", timeout=10, deadline_seconds=DEADLINE,
        )
        elapsed = time.monotonic() - started
    finally:
        listener.close()
        thread.join(timeout=10)
    _assert_bounded(report, elapsed)
    assert report["reachability"] == "deadline_exceeded"


def test_deadline_bounds_a_trickling_tls_handshake(monkeypatch, tmp_path) -> None:
    cert_pem, key_pem = _self_signed_cert(TLS_NAME)
    ca_file = tmp_path / "pinned-ca.pem"
    ca_file.write_bytes(cert_pem)
    upstream = _TlsServer(cert_pem, key_pem, handler=lambda tls: tls.sendall(_http_response(b"{}")))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind((HOST, 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    done = threading.Event()

    def relay() -> None:
        listener.settimeout(10)
        try:
            client, _ = listener.accept()
        except OSError:
            return
        server = socket.create_connection((HOST, upstream.port), timeout=10)
        with client, server:
            client.settimeout(0.05)
            server.settimeout(0.05)
            while not done.is_set():
                try:
                    data = client.recv(4096)
                    if not data:
                        return
                    server.sendall(data)
                except TimeoutError:
                    pass
                except OSError:
                    return
                try:
                    data = server.recv(64)
                    if not data:
                        return
                    for offset in range(0, len(data), 8):
                        time.sleep(0.06)
                        client.sendall(data[offset:offset + 8])
                except TimeoutError:
                    pass
                except OSError:
                    return

    thread = threading.Thread(target=relay, daemon=True)
    thread.start()
    try:
        started = time.monotonic()
        report = _run(
            monkeypatch, host=HOST, port=port, tls_server_name=TLS_NAME, ca_file=ca_file,
            timeout=10, deadline_seconds=DEADLINE,
        )
        elapsed = time.monotonic() - started
    finally:
        done.set()
        listener.close()
        thread.join(timeout=10)
        upstream.close()
    _assert_bounded(report, elapsed)
    assert report["reachability"] == "deadline_exceeded"
