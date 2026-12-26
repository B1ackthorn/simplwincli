from __future__ import annotations

import os
import base64
import hashlib
from contextlib import ExitStack
import socket as _socket
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from simplwin_fsio import FileLock, create_exclusive, lock_path_for, sync_file

from .auth_ledger import charged_login
from .connection import (
    ConnectionFactory,
    SessionAuthenticationRefused,
    SessionConnectionFailed,
)
from .route import Route, has_legacy_alias, open_route_socket, route_for


class HostKeyRequired(RuntimeError):
    code = "FIELD-HOST-KEY-REQUIRED"


def _field_pin_policy(known_hosts: Path, accepted: str | None):
    import paramiko

    class PinPolicy(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            if accepted != fingerprint:
                raise HostKeyRequired(f"FIELD-HOST-KEY-REQUIRED: {fingerprint}; confirm the selected site and target, then supply this fingerprint")
            lock_target = lock_path_for(known_hosts)
            with FileLock(lock_target, create=lock_target != known_hosts):
                descriptor = os.open(known_hosts, os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
                with os.fdopen(descriptor, "r+", encoding="utf-8", newline="\n") as stream:
                    pinned = paramiko.HostKeys(str(known_hosts))
                    existing = pinned.lookup(hostname)
                    if existing and any(item.asbytes() != key.asbytes() for item in existing.values()):
                        raise HostKeyRequired("FIELD-HOST-KEY-CHANGED: an existing pin cannot be replaced by field enrollment")
                    if not existing:
                        stream.write(f"{hostname} {key.get_name()} {key.get_base64()}\n")
                        stream.flush()
                        sync_file(stream.fileno())
            client.get_host_keys().add(hostname, key.get_name(), key)

    return PinPolicy()

def ledgered_connect(client: Any, host: str, port: int, *, username: str, operation: str,
                     timeout: float, route: Route | None = None, **connect_kwargs: Any) -> None:
    route = route or route_for(host)
    ssh_host = route.ssh_host(host)
    with ExitStack() as tickets:
        tickets.enter_context(charged_login(ssh_host, port, username, client=client, operation=operation))
        if ssh_host != host and has_legacy_alias(host, route):
            tickets.enter_context(charged_login(host, port, username, client=client, operation=operation))
        sock = None
        if route.kind != "direct":
            sock = open_route_socket(host, port, timeout=timeout, route=route)
            connect_kwargs["sock"] = sock
        try:
            client.connect(ssh_host, port=port, username=username, timeout=timeout, **connect_kwargs)
        except BaseException:
            if sock is not None:
                sock.close()
            raise


READ_POLL_SECONDS = 0.25
RECV_BUF = 8192


@runtime_checkable
class Transport(Protocol):
    def send(self, data: bytes) -> None: ...

    def recv(self, size: int = RECV_BUF) -> bytes:
        """A timeout must return control to the reader loop. An empty result means end of stream."""

    def close(self) -> None: ...


class TcpTransport:
    """The legacy plain-CTP path: a raw TCP socket to port 41795."""

    def __init__(self, host: str, port: int, *, timeout: float) -> None:
        self._sock = _socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(READ_POLL_SECONDS)

    @property
    def raw(self) -> Any:
        return self._sock

    def send(self, data: bytes) -> None:
        self._sock.sendall(data)

    def recv(self, size: int = RECV_BUF) -> bytes:
        return self._sock.recv(size)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


class SshShellTransport:
    """Close both channel and client because a half-open connection still occupies the processor session."""

    def __init__(self, client: Any, channel: Any) -> None:
        self._client = client
        self._channel = channel
        self._channel.settimeout(READ_POLL_SECONDS)

    @property
    def raw(self) -> Any:
        return self._channel

    @property
    def client(self) -> Any:
        return self._client

    def open_sftp(self) -> Any:
        return self._client.open_sftp()

    def target_identity_sha256(self, timeout: float) -> str:
        from simpl_uploader._identity import capture_target_identity_on_client

        return capture_target_identity_on_client(self._client, op_timeout_sec=timeout)["identity_sha256"]

    def remote_host_key(self) -> tuple[str, bytes]:
        transport = self._client.get_transport()
        if transport is None:  # pragma: no cover - a closed client
            raise RuntimeError("SSH transport is unavailable")
        key = transport.get_remote_server_key()
        return key.get_name(), key.asbytes()

    def send(self, data: bytes) -> None:
        self._channel.sendall(data)

    def recv(self, size: int = RECV_BUF) -> bytes:
        return self._channel.recv(size)

    def close(self) -> None:
        for handle in (self._channel, self._client):
            try:
                handle.close()
            except Exception:  # noqa: BLE001 - shutdown must not raise
                pass


def connect_tcp(host: str, port: int, *, timeout: float) -> TcpTransport:
    """The caller must already hold the target lease."""

    return TcpTransport(host, port, timeout=timeout)


def connect_ssh_shell(
    host: str,
    port: int,
    *,
    username: str,
    password: str | None,
    key_filename: str | Path | None,
    known_hosts: str | Path,
    timeout: float,
    width: int = 220,
    height: int = 400,
    route: Route | None = None,
    field_host_key: str | None = None,
    field_enrollment: bool = False,
) -> SshShellTransport:
    import paramiko

    client = paramiko.SSHClient()
    try:
        client.load_host_keys(str(known_hosts))
        client.set_missing_host_key_policy(
            _field_pin_policy(Path(known_hosts), field_host_key) if field_enrollment else paramiko.RejectPolicy()
        )
        ledgered_connect(
            client,
            host,
            port,
            username=username,
            operation="console session",
            timeout=timeout,
            route=route,
            password=password,
            key_filename=str(key_filename) if key_filename is not None else None,
            look_for_keys=False,
            allow_agent=False,
            banner_timeout=timeout,
            auth_timeout=timeout,
            channel_timeout=timeout,
        )
        # A wide PTY keeps the firmware from splitting long reply lines.
        channel = client.invoke_shell(width=width, height=height)
    except Exception as exc:
        try:
            client.close()
        except Exception:  # noqa: BLE001 - shutdown must not mask the cause
            pass
        if isinstance(exc, paramiko.AuthenticationException):
            raise SessionAuthenticationRefused(
                "SSH authentication was refused; further login attempts are disabled"
            ) from exc
        if isinstance(exc, (paramiko.SSHException, OSError, EOFError)):
            raise SessionConnectionFailed(
                f"SSH connection failed ({type(exc).__name__})"
            ) from exc
        raise
    return SshShellTransport(client, channel)


MAX_TRUST_FILE_BYTES = 2 * 1024 * 1024


def pinned_known_hosts(known_hosts: str | Path | None) -> Path:
    if known_hosts is None:
        raise RuntimeError("SSH requires a dedicated pinned known_hosts file")
    known_hosts_path = Path(known_hosts).expanduser().absolute()
    if known_hosts_path.is_symlink() or not known_hosts_path.is_file():
        raise RuntimeError("known_hosts must be a regular non-symlink file")
    if known_hosts_path.stat().st_size > MAX_TRUST_FILE_BYTES:
        raise RuntimeError("known_hosts exceeds the 2 MiB trust-file limit")
    return known_hosts_path


def validated_ssh_factory(
    host: str,
    port: int,
    *,
    username: str,
    password: str | None,
    known_hosts: str | Path | None,
    identity_file: str | Path | None,
    timeout: float,
    route: Route | None = None,
    field_host_key: str | None = None,
    field_enrollment: bool = False,
):
    import os
    import stat as _stat

    known_hosts_path = pinned_known_hosts(known_hosts)
    key_filename = None
    if identity_file is not None:
        identity_path = Path(identity_file).expanduser().absolute()
        if identity_path.is_symlink() or not identity_path.is_file():
            raise RuntimeError("identity_file must be a regular non-symlink file")
        if identity_path.stat().st_size > MAX_TRUST_FILE_BYTES:
            raise RuntimeError("identity_file exceeds the 2 MiB trust-file limit")
        if os.name == "posix" and _stat.S_IMODE(identity_path.stat().st_mode) & 0o077:
            raise RuntimeError("identity_file permissions must deny group/other access")
        key_filename = str(identity_path)
    if (password is None) == (key_filename is None):
        raise RuntimeError("SSH requires exactly one password reference or identity_file")
    try:
        import paramiko  # noqa: F401
    except ImportError as exc:  # pragma: no cover - environment-dependent
        raise RuntimeError(
            "paramiko is required for SSH transport. Install with: pip install paramiko"
        ) from exc

    selected_route = route or route_for(host)
    return ConnectionFactory(
        lambda: connect_ssh_shell(
            host,
            port,
            username=username,
            password=password,
            key_filename=key_filename,
            known_hosts=known_hosts_path,
            timeout=timeout,
            route=selected_route,
            field_host_key=field_host_key,
            field_enrollment=field_enrollment,
        )
    )


def connect_ssh_client(
    host: str,
    port: int,
    *,
    username: str,
    password: str | None,
    known_hosts: str | Path,
    timeout: float = 30.0,
) -> Any:
    import paramiko

    client = paramiko.SSHClient()
    try:
        client.load_host_keys(str(known_hosts))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        ledgered_connect(
            client,
            host,
            port,
            username=username,
            operation="ssh client",
            timeout=timeout,
            password=password,
            banner_timeout=timeout,
            auth_timeout=timeout,
            channel_timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
        )
    except Exception as exc:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass
        if isinstance(exc, paramiko.AuthenticationException):
            raise SessionAuthenticationRefused(
                "SSH authentication was refused; further login attempts are disabled"
            ) from exc
        if isinstance(exc, (paramiko.SSHException, OSError, EOFError)):
            raise SessionConnectionFailed(
                f"SSH connection failed ({type(exc).__name__})"
            ) from exc
        raise
    return client


class SshFileTransport:
    def __init__(self, client: Any) -> None:
        self._client = client

    def open_sftp(self, timeout: float | None = None) -> Any:
        """Bound subsystem startup by closing the connection if Paramiko's request never returns."""

        if timeout is None:
            return self._client.open_sftp()
        import paramiko

        transport = self._client.get_transport()
        if transport is None or not transport.is_active():
            raise SessionConnectionFailed("SSH transport is unavailable")
        channel = transport.open_session(timeout=timeout)
        channel.settimeout(timeout)
        channel.invoke_subsystem("sftp")
        return paramiko.SFTPClient(channel)

    def remote_host_key(self) -> tuple[str, bytes]:
        transport = self._client.get_transport()
        if transport is None:  # pragma: no cover - a closed client
            raise RuntimeError("SSH transport is unavailable")
        key = transport.get_remote_server_key()
        return key.get_name(), key.asbytes()

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:  # noqa: BLE001 - shutdown must not raise
            pass


def _load_host_key_snapshot(client: Any, snapshot: bytes) -> None:
    """Parse exactly the reviewed known_hosts bytes so replacing the original file cannot change trust."""

    import tempfile

    with tempfile.TemporaryDirectory(prefix="simplwin-known-hosts-") as directory:
        path = Path(directory) / "known_hosts"
        create_exclusive(path, snapshot, durable=False)
        client.load_host_keys(str(path))


def connect_ssh_file_client(
    host: str,
    port: int,
    *,
    username: str,
    password: str,
    known_hosts_snapshot: bytes,
    timeout: float,
) -> SshFileTransport:
    return _connect_file_client(
        host, port, username=username, password=password, known_hosts=bytes(known_hosts_snapshot), timeout=timeout,
    )


def connect_field_file_client(
    host: str,
    port: int,
    *,
    username: str,
    password: str,
    known_hosts: Path,
    timeout: float,
    route: Route,
    field_host_key: str | None = None,
) -> SshFileTransport:
    """File transfer over the field route, with the same first-contact pinning as the field console."""

    return _connect_file_client(
        host, port, username=username, password=password, known_hosts=pinned_known_hosts(known_hosts),
        timeout=timeout, route=route, field_host_key=field_host_key,
    )


def _connect_file_client(
    host: str, port: int, *, username: str, password: str, known_hosts: bytes | Path, timeout: float,
    route: Route | None = None, field_host_key: str | None = None,
) -> SshFileTransport:
    import paramiko

    client = paramiko.SSHClient()
    try:
        if isinstance(known_hosts, bytes):
            _load_host_key_snapshot(client, known_hosts)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            client.load_host_keys(str(known_hosts))
            client.set_missing_host_key_policy(_field_pin_policy(known_hosts, field_host_key))
        ledgered_connect(
            client,
            host,
            port,
            username=username,
            operation="file transfer",
            timeout=timeout,
            route=route,
            password=password,
            look_for_keys=False,
            allow_agent=False,
            banner_timeout=timeout,
            auth_timeout=timeout,
            channel_timeout=timeout,
        )
    except Exception as exc:
        try:
            client.close()
        except Exception:  # noqa: BLE001 - shutdown must not mask the cause
            pass
        if isinstance(exc, paramiko.AuthenticationException):
            raise SessionAuthenticationRefused(
                "SSH authentication was refused; further login attempts are disabled"
            ) from exc
        if isinstance(exc, (paramiko.SSHException, OSError, EOFError)):
            raise SessionConnectionFailed(
                f"SSH connection failed ({type(exc).__name__})"
            ) from exc
        raise
    return SshFileTransport(client)


def validated_sftp_factory(
    host: str,
    port: int,
    *,
    username: str,
    password: str,
    known_hosts_snapshot: bytes,
    timeout: float,
) -> ConnectionFactory:
    if not isinstance(known_hosts_snapshot, bytes) or not known_hosts_snapshot.strip():
        raise RuntimeError("SSH requires a non-empty pinned known_hosts snapshot")
    if len(known_hosts_snapshot) > MAX_TRUST_FILE_BYTES:
        raise RuntimeError("known_hosts exceeds the 2 MiB trust-file limit")
    if not password:
        raise RuntimeError("SSH file transfer requires a password reference")
    try:
        import paramiko  # noqa: F401
    except ImportError as exc:  # pragma: no cover - environment-dependent
        raise RuntimeError("paramiko is required for SSH transport") from exc
    snapshot = bytes(known_hosts_snapshot)
    return ConnectionFactory(
        lambda: connect_ssh_file_client(
            host, port, username=username, password=password,
            known_hosts_snapshot=snapshot, timeout=timeout,
        )
    )
