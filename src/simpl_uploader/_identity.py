from __future__ import annotations

from hashlib import sha256
import json
import math
from typing import Any

from ._transport import paramiko

from simplwin_assets import canonical_json

from ._ssh import UploadError, open_ssh


IDENTITY_SCHEMA = "simplwin.target-identity/v1"
MAX_IDENTITY_OUTPUT_BYTES = 64 * 1024
IDENTITY_COMMANDS = ("ver", "hostname")


def _normalized_output(payload: bytes) -> str:
    text = payload.decode("utf-8", errors="replace").replace("\r\n", "\n").replace(
        "\r", "\n"
    )
    return "\n".join(line.rstrip() for line in text.strip().split("\n"))


def _command(client: paramiko.SSHClient, command: str, timeout: float) -> str:
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        stdin.close()
        output = stdout.read(MAX_IDENTITY_OUTPUT_BYTES + 1)
        if len(output) > MAX_IDENTITY_OUTPUT_BYTES:
            stdout.channel.close()
            raise UploadError("target_identity", "identity probe output exceeds 64 KiB")
        error = stderr.read(MAX_IDENTITY_OUTPUT_BYTES + 1)
        exit_code = stdout.channel.recv_exit_status()
    except (TimeoutError, OSError, paramiko.SSHException) as exc:
        raise UploadError(
            "target_identity", f"identity probe {command!r} failed: {exc}"
        ) from exc
    if len(output) + len(error) > MAX_IDENTITY_OUTPUT_BYTES:
        raise UploadError("target_identity", "identity probe output exceeds 64 KiB")
    if exit_code != 0:
        raise UploadError(
            "target_identity", f"identity probe {command!r} exited {exit_code}"
        )
    return _normalized_output(output + ((b"\n" + error) if error else b""))


def capture_target_identity_on_client(
    client: paramiko.SSHClient,
    *,
    op_timeout_sec: float,
) -> dict[str, Any]:
    if (
        isinstance(op_timeout_sec, bool)
        or not isinstance(op_timeout_sec, (int, float))
        or not math.isfinite(float(op_timeout_sec))
        or not 0 < float(op_timeout_sec) <= 120.0
    ):
        raise UploadError("invalid_input", "identity timeout must be from 0 to 120s")
    transport = client.get_transport()
    if transport is None:
        raise UploadError("target_identity", "SSH transport is unavailable")
    try:
        key = transport.get_remote_server_key()
        key_bytes = key.asbytes()
        key_type = key.get_name()
    except (AttributeError, OSError, paramiko.SSHException) as exc:
        raise UploadError("target_identity", "remote host key is unavailable") from exc
    if (
        not isinstance(key_bytes, bytes)
        or not 1 <= len(key_bytes) <= 16 * 1024
        or not isinstance(key_type, str)
        or not 1 <= len(key_type) <= 64
    ):
        raise UploadError("target_identity", "remote host key contract is invalid")
    responses = {
        command: _command(client, command, op_timeout_sec)
        for command in IDENTITY_COMMANDS
    }
    core = {
        "schema_version": IDENTITY_SCHEMA,
        "host_key": {
            "type": key_type,
            "sha256": sha256(key_bytes).hexdigest(),
        },
        "probes": {
            command: sha256(responses[command].encode("utf-8")).hexdigest()
            for command in IDENTITY_COMMANDS
        },
    }
    return {
        **core,
        "identity_sha256": sha256(canonical_json(core)).hexdigest(),
        "responses": responses,
    }


def inspect_target_identity(
    host: str,
    user: str,
    password: str,
    known_hosts: str,
    *,
    port: int = 22,
    connect_timeout_sec: float = 10.0,
    op_timeout_sec: float = 15.0,
) -> dict[str, Any]:
    client = open_ssh(
        host,
        user,
        password,
        known_hosts,
        connect_timeout_sec,
        port=port,
    )
    try:
        value = capture_target_identity_on_client(
            client, op_timeout_sec=op_timeout_sec
        )
    finally:
        client.close()
    return json.loads(json.dumps(value, sort_keys=True))
