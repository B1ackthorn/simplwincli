from __future__ import annotations

from ._transport import paramiko

from ._ssh import UploadError
from ._paths import validate_slot

_SUCCESS_MARKERS = (
    "Program Start successfully sent",
    "Restarting Program:",
)

_FAILURE_MARKERS = (
    "Error:",
    "No LPZ",
    "No CPZ",
    "Aborting",
    "Unable to load",
    "Unknown Parameter",
)


def progload_success(text: str) -> bool:
    for marker in _FAILURE_MARKERS:
        if marker in text:
            return False
    for marker in _SUCCESS_MARKERS:
        if marker in text:
            return True
    return False


def run_progload(
    client: paramiko.SSHClient,
    slot: int = 1,
    op_timeout_sec: float = 120.0,
) -> tuple[bool, str, int]:
    slot = validate_slot(slot)
    cmd = f"progload -P:{slot}"

    try:
        stdin, stdout, stderr = client.exec_command(cmd, timeout=op_timeout_sec)
    except paramiko.SSHException as exc:
        raise UploadError("exec_open", f"exec_command failed: {exc}")

    stdin.close()

    # Crestron processors report progload diagnostics on stdout.
    try:
        output = stdout.read().decode("utf-8", errors="replace")
        exit_code = stdout.channel.recv_exit_status()
    except (TimeoutError, paramiko.SSHException) as exc:
        raise UploadError("exec_read", f"progload timed out or SSH error reading output: {exc}")

    verdict = progload_success(output)
    return verdict, output, exit_code
