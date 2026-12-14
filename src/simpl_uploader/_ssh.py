from __future__ import annotations

import socket
from pathlib import Path

from simplwin_session.connection import (
    SessionAuthenticationRefused,
    SessionConnectionFailed,
    SessionReconnectBlocked,
)
from simplwin_session.transports import ledgered_connect

from ._transport import (  # noqa: F401  (re-exported)
    TransportUnavailableError,
    UploadError,
    paramiko,
    require_transport,
)


def open_ssh(
    host: str,
    user: str,
    password: str,
    known_hosts: str | Path,
    connect_timeout_sec: float = 10.0,
    port: int = 22,
    operation: str = "deploy",
) -> paramiko.SSHClient:
    require_transport()
    host_keys = Path(known_hosts).expanduser().absolute()
    if host_keys.is_symlink() or not host_keys.is_file():
        raise UploadError("host_key", "known_hosts must be a regular non-symlink file")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise UploadError("invalid_input", "SSH port must be between 1 and 65535")
    client = paramiko.SSHClient()
    try:
        client.load_host_keys(str(host_keys))
    except (OSError, ValueError, paramiko.SSHException) as exc:
        client.close()
        raise UploadError("host_key", f"cannot load pinned known_hosts: {exc}") from exc
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    try:
        ledgered_connect(
            client,
            host,
            port,
            username=user,
            operation=operation,
            timeout=connect_timeout_sec,
            password=password,
            banner_timeout=connect_timeout_sec,
            auth_timeout=connect_timeout_sec,
            look_for_keys=False,
            allow_agent=False,
        )
    except SessionAuthenticationRefused as exc:
        client.close()
        raise UploadError("auth", str(exc)) from exc
    except SessionReconnectBlocked as exc:
        client.close()
        raise UploadError("auth_budget", str(exc)) from exc
    except SessionConnectionFailed as exc:
        client.close()
        raise UploadError("tcp_connect", str(exc)) from exc
    except (
        paramiko.BadHostKeyException,
        paramiko.AuthenticationException,
        paramiko.ssh_exception.NoValidConnectionsError,
        socket.timeout,
        socket.gaierror,
        ConnectionRefusedError,
        OSError,
        paramiko.ssh_exception.SSHException,
    ) as exc:
        client.close()
        if isinstance(exc, paramiko.BadHostKeyException):
            raise UploadError(
                "host_key", f"processor host key mismatch for {host}: {exc}"
            ) from exc
        if isinstance(exc, paramiko.AuthenticationException):
            raise UploadError(
                "auth", f"Authentication failed for user '{user}': {exc}"
            ) from exc
        if isinstance(exc, paramiko.ssh_exception.NoValidConnectionsError):
            raise UploadError("tcp_connect", f"No valid connections: {exc}") from exc
        if isinstance(exc, socket.timeout):
            raise UploadError(
                "tcp_connect", f"TCP connect timed out after {connect_timeout_sec}s"
            ) from exc
        if isinstance(exc, socket.gaierror):
            raise UploadError(
                "tcp_connect", f"DNS/address error for '{host}': {exc}"
            ) from exc
        if isinstance(exc, ConnectionRefusedError):
            raise UploadError("tcp_connect", f"Connection refused by {host}") from exc
        if isinstance(exc, OSError):
            raise UploadError("tcp_connect", f"TCP connect failed: {exc}") from exc
        message = str(exc)
        if "known_hosts" in message or "host key" in message.casefold():
            raise UploadError(
                "host_key", f"processor host key was not pinned: {exc}"
            ) from exc
        raise UploadError("handshake", f"SSH handshake failed: {exc}") from exc

    return client
