from __future__ import annotations

from pathlib import Path, PurePosixPath
from hashlib import sha256
import re

from ._transport import paramiko

from ._ssh import UploadError

_REMOTE_STAGING_DIR = "/user"
_CHUNK_SIZE = 32_768
_SAFE_NAME = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,126}\.lpz$", re.IGNORECASE
)


def _validate_remote_name(value: str) -> str:
    if not isinstance(value, str) or not _SAFE_NAME.fullmatch(value):
        raise UploadError(
            "invalid_input",
            "remote staging name must be a simple safe .lpz basename",
        )
    if PurePosixPath(value).name != value:
        raise UploadError("invalid_input", "remote staging name must not contain a path")
    return value


def sftp_put(
    client: paramiko.SSHClient,
    lpz_path: str | Path,
    op_timeout_sec: float = 120.0,
    *,
    remote_name: str | None = None,
    exclusive: bool = False,
) -> tuple[str, int]:
    lpz = Path(lpz_path)
    if not lpz.exists():
        raise UploadError("sftp_open", f".lpz not found: {lpz}")

    name = _validate_remote_name(remote_name or lpz.name)
    remote_path = str(PurePosixPath(_REMOTE_STAGING_DIR) / name)

    try:
        sftp = client.open_sftp()
    except paramiko.SSHException as exc:
        raise UploadError("sftp_init", f"SFTP subsystem failed to open: {exc}")

    sftp.get_channel().settimeout(op_timeout_sec)

    total = 0
    try:
        with sftp.open(remote_path, "wx" if exclusive else "wb") as remote_file:
            with open(lpz, "rb") as local_file:
                while True:
                    chunk = local_file.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    remote_file.write(chunk)
                    total += len(chunk)
    except FileNotFoundError as exc:
        raise UploadError("sftp_open", f"SFTP open failed for '{remote_path}': {exc}")
    except IOError as exc:
        raise UploadError("sftp_write", f"SFTP write error ({total} bytes sent): {exc}")
    except paramiko.SSHException as exc:
        raise UploadError("sftp_write", f"SFTP SSH error ({total} bytes sent): {exc}")
    finally:
        sftp.close()

    return remote_path, total


def sftp_remove(
    client: paramiko.SSHClient,
    remote_path: str,
    op_timeout_sec: float = 30.0,
) -> None:
    path = PurePosixPath(remote_path)
    if path.parent.as_posix() != _REMOTE_STAGING_DIR or path.name != remote_path.rsplit("/", 1)[-1]:
        raise UploadError("invalid_input", "refusing to remove a path outside /user")
    try:
        sftp = client.open_sftp()
    except paramiko.SSHException as exc:
        raise UploadError("cleanup", f"SFTP subsystem failed to open for cleanup: {exc}")
    try:
        sftp.get_channel().settimeout(op_timeout_sec)
        sftp.remove(remote_path)
    except (FileNotFoundError, IOError, paramiko.SSHException) as exc:
        raise UploadError("cleanup", f"could not remove staging file '{remote_path}': {exc}")
    finally:
        sftp.close()


def sftp_sha256(
    client: paramiko.SSHClient,
    remote_path: str,
    op_timeout_sec: float,
    *,
    max_bytes: int,
) -> tuple[str, int]:
    path = PurePosixPath(remote_path)
    allowed_parent = path.parent.as_posix() == _REMOTE_STAGING_DIR or bool(
        re.fullmatch(r"/program(?:0[1-9]|10)", path.parent.as_posix())
    )
    if (
        not allowed_parent
        or not _SAFE_NAME.fullmatch(path.name)
        or path.name != remote_path.rsplit("/", 1)[-1]
    ):
        raise UploadError("invalid_input", "refusing to hash an unbounded remote path")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise UploadError("invalid_input", "max_bytes must be a positive integer")
    try:
        sftp = client.open_sftp()
    except paramiko.SSHException as exc:
        raise UploadError("sftp_verify", f"SFTP subsystem failed to open: {exc}")
    digest = sha256()
    total = 0
    try:
        sftp.get_channel().settimeout(op_timeout_sec)
        with sftp.open(remote_path, "rb") as remote_file:
            while True:
                chunk = remote_file.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise UploadError(
                        "sftp_verify", "remote LPZ exceeds the expected size bound"
                    )
                digest.update(chunk)
    except UploadError:
        raise
    except (FileNotFoundError, IOError, paramiko.SSHException) as exc:
        raise UploadError("sftp_verify", f"cannot read back '{remote_path}': {exc}")
    finally:
        sftp.close()
    return digest.hexdigest(), total
