"""Retain a digest-verified rollback before replacing the route's hosting slot."""

from __future__ import annotations

from pathlib import Path
import re
import stat
from typing import Any, Mapping

from ._sftp import sftp_put, sftp_sha256
from ._ssh import UploadError
from ._transport import paramiko


def stage_verified_rollback(
    client: Any, path: Path, identity: Mapping[str, Any], *, slot: int, timeout: float
) -> dict[str, Any]:
    digest, size = identity["sha256"], identity["bytes"]
    if (
        not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or type(size) is not int or not 1 <= size <= 128 * 1024 * 1024
        or type(slot) is not int or not 1 <= slot <= 10
    ):
        raise UploadError("rollback_stage", "rollback staging requires a bounded artifact identity and slot")
    name = f"simplwin-rollback-{slot:02d}-{digest}.lpz"
    remote_path = f"/user/{name}"
    sftp = None
    existed = False
    try:
        sftp = client.open_sftp()
        sftp.get_channel().settimeout(timeout)
        try:
            info = sftp.lstat(remote_path)
        except FileNotFoundError:
            info = None
        if info is not None:
            if type(info.st_mode) is not int or not stat.S_ISREG(info.st_mode) or info.st_size != size:
                raise UploadError("rollback_stage", "existing rollback staging path has an unexpected type or size")
            existed = True
    except (OSError, paramiko.SSHException) as exc:
        raise UploadError("rollback_stage", f"cannot inspect rollback staging: {type(exc).__name__}") from exc
    finally:
        if sftp is not None:
            sftp.close()
    try:
        if not existed:
            staged_path, sent = sftp_put(client, path, timeout, remote_name=name, exclusive=True)
            if staged_path != remote_path or sent != size:
                raise UploadError("rollback_stage", "rollback staging write did not preserve its byte identity")
        observed = sftp_sha256(client, remote_path, timeout, max_bytes=size)
        if observed != (digest, size):
            raise UploadError("rollback_stage", "rollback staging readback differs from the locked LPZ")
    except UploadError as exc:
        raise UploadError("rollback_stage", exc.fail_reason) from exc
    return {"path": remote_path, "sha256": digest, "bytes": size, "verified": True, "retained": True, "reused": existed}
