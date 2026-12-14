"""Capture a touch panel display on one leased SSH connection."""

from __future__ import annotations

import os
import re
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from simplwin_fsio import write_atomic

from .actor import ANSI_RE, PROMPT_TAIL_RE, owned_transport
from .connection import SessionActorError
from .credentials import read_credential_env
from .lease import TargetKey, now_iso
from .route import inspect_route
from .transports import connect_ssh_client, pinned_known_hosts

MAX_PNG_BYTES = 16 * 1024 * 1024
CAPTURE_TIMEOUT = 30
_CONSOLE_LIMIT = 32 * 1024
_SAVED = re.compile(rb"(?:^|[\r\n])PNG File Saved![ \t]*[\r\n]")
_DESTINATION = re.compile(rb"^Generating a screen shot to (.+)$", re.I)
_DENIED = re.compile(
    rb"\b(?:denied|not authori[sz]ed|not allowed|no permission|insufficient (?:access|privileges)"
    rb"|(?:do not|don't) have (?:the )?(?:permission|access rights))\b", re.I,
)
_LOG_PNG = re.compile(
    rb"(?:/mnt/sdcard/ROMDISK)?(/logs/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*"
    rb"[A-Za-z0-9_-][A-Za-z0-9._-]*\.(?i:png))"
)


class PanelScreenshotError(RuntimeError):
    pass


@dataclass(frozen=True)
class PanelScreenshot:
    png: bytes
    captured_utc: str

    def save(self, path: Path) -> dict:
        write_atomic(path, self.png, expect_new=True)
        return {"path": str(path), "size_bytes": len(self.png), "captured_utc": self.captured_utc}


def _read_until(channel, pattern: re.Pattern[bytes], *, check_denial: bool = False) -> bytes:
    reply = bytearray()
    while len(reply) < _CONSOLE_LIMIT:
        chunk = channel.recv(min(4096, _CONSOLE_LIMIT - len(reply)))
        if not chunk:
            raise PanelScreenshotError("PANEL-SCREENSHOT-INCOMPLETE: console closed before completion")
        reply.extend(chunk)
        clean = ANSI_RE.sub(b"", reply)
        if check_denial and _DENIED.search(clean):
            raise PanelScreenshotError("PANEL-SCREENSHOT-DENIED: the panel denied SCREENSHOT")
        if match := pattern.search(clean):
            return clean[:match.end()]
    raise PanelScreenshotError("PANEL-SCREENSHOT-INCOMPLETE: console reply exceeds the size limit")


def _remote_path(reply: bytes) -> PurePosixPath:
    paths = [m[1] for line in reply.splitlines() if (m := _DESTINATION.fullmatch(line.strip()))]
    if len(paths) != 1 or not (match := _LOG_PNG.fullmatch(paths[0])):
        raise PanelScreenshotError("PANEL-SCREENSHOT-PATH: expected one PNG path under /logs")
    return PurePosixPath(match[1].decode("ascii"))


def _download(sftp, path: PurePosixPath) -> bytes:
    directory = PurePosixPath("/logs")
    for component in path.relative_to(directory).parts[:-1]:
        directory /= component
        if not stat.S_ISDIR(sftp.lstat(str(directory)).st_mode or 0):
            raise PanelScreenshotError("PANEL-SCREENSHOT-PATH: invalid directory under /logs")
    info = sftp.lstat(str(path))
    if not stat.S_ISREG(info.st_mode or 0):
        raise PanelScreenshotError("PANEL-SCREENSHOT-PATH: expected a regular file under /logs")
    if info.st_size is None or not 0 < info.st_size <= MAX_PNG_BYTES:
        raise PanelScreenshotError("PANEL-SCREENSHOT-SIZE: PNG size outside capture limit")
    with sftp.open(str(path), "rb") as remote:
        png = remote.read(info.st_size + 1)
    if len(png) != info.st_size:
        raise PanelScreenshotError("PANEL-SCREENSHOT-SIZE: PNG changed during transfer")
    if (png[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
            or not png.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82")):
        raise PanelScreenshotError("PANEL-SCREENSHOT-FORMAT: incomplete or invalid PNG")
    return png


def capture_screenshot(host: str, *, port: int = 22, known_hosts: Path | None = None) -> PanelScreenshot:
    import paramiko

    inspect_route(host, port)
    trust = pinned_known_hosts(known_hosts or os.environ.get("SIMPL_KNOWN_HOSTS"))
    source = os.environ.get("SIMPLWIN_CREDENTIAL_ENV_FILE")
    account = read_credential_env(Path(source).expanduser()) if source else os.environ
    user, password = account.get("CRESTRON_USER"), account.get("CRESTRON_PASS")
    if not user or not password:
        raise ValueError("configure the console account before capturing a panel")

    def connect():
        return connect_ssh_client(host, port, username=user, password=password, known_hosts=trust, timeout=8)

    try:
        with owned_transport(TargetKey(host, port), connect, operation="panel-screenshot") as owner:
            client = owner.handle
            deadline = time.monotonic() + CAPTURE_TIMEOUT
            expired = threading.Event()

            def expire() -> None:
                expired.set()
                client.close()

            # Paramiko's PTY, shell and subsystem requests can wait past a channel read timeout.
            watchdog = threading.Timer(CAPTURE_TIMEOUT, expire)
            watchdog.daemon = True
            watchdog.start()
            try:
                with client.invoke_shell(width=220, height=400) as shell:
                    shell.settimeout(CAPTURE_TIMEOUT)
                    _read_until(shell, PROMPT_TAIL_RE)
                    shell.sendall(b"SCREENSHOT\r")
                    path = _remote_path(_read_until(shell, _SAVED, check_denial=True))
                    captured = now_iso()
                    with client.open_sftp() as sftp:
                        png = _download(sftp, path)
            except TimeoutError:
                expired.set()
                raise
            finally:
                watchdog.cancel()
                watchdog.join()
                # A Windows timer can fire just before the monotonic clock reaches the deadline.
                if expired.is_set() or time.monotonic() >= deadline:
                    raise PanelScreenshotError("PANEL-SCREENSHOT-TIMEOUT: capture deadline expired") from None
    except SessionActorError as exc:
        raise PanelScreenshotError(getattr(exc, "code", "PANEL-SCREENSHOT-SESSION")) from None
    except (paramiko.SSHException, OSError, EOFError) as exc:
        raise PanelScreenshotError(f"PANEL-SCREENSHOT-TRANSFER: {type(exc).__name__}") from None
    return PanelScreenshot(png, captured)
