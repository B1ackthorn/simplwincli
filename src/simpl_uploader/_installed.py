"""An admitted LPZ must identify both the upload and the files running in a slot."""
from __future__ import annotations

import hashlib
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simplwin_artifact.diff import load_lpz
from simplwin_fsio import create_exclusive

from ._paths import program_directory_sftp
from ._ssh import UploadError


@dataclass(frozen=True)
class BoundLPZ:
    path: Path
    digest: str
    members: dict[str, str]

    @classmethod
    def pin(cls, directory: Path, path: Path, digest: str) -> BoundLPZ:
        directory.mkdir(mode=0o700)
        pinned = directory / path.name
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError("invalid archive")
            create_exclusive(pinned, path.read_bytes())
            snapshot = load_lpz(pinned)
            members = {entry.name: entry.sha256 for entry in snapshot.entries}
            if (snapshot.sha256 != digest or "boot.bt" not in members
                    or any(name.count("/") > 8 or name.lower().endswith((".lpz", ".cpz", ".zip"))
                           for name in members)):
                raise ValueError("invalid member set or archive identity")
        except (OSError, ValueError) as exc:
            raise UploadError("invalid_input", "the LPZ changed or cannot identify the installed files") from exc
        return cls(pinned, digest, members)

    def matches(self, inventory: dict[str, Any], *, staged: str | None = None) -> bool:
        entries = dict(inventory)
        archives = [name for name in entries if name.lower().endswith(".lpz")]
        if len(archives) > 1 or (archives and entries.pop(archives[0]) not in (self.digest, staged)):
            return False
        if entries.get("hashFile.hash") == {}:
            del entries["hashFile.hash"]
        return entries == self.members

    def verify_file(self) -> None:
        if self.path.is_symlink() or hashlib.sha256(self.path.read_bytes()).hexdigest() != self.digest:
            raise UploadError("invalid_input", "the admitted archive changed")


def installed_files(client, slot: int, timeout: float) -> dict[str, Any]:
    from simplwin_transaction.slot import _checked_entries, _remote_digest, is_directory

    def read_directory(remote: str, prefix: str = "") -> dict[str, Any]:
        if prefix.count("/") > 8:
            raise ValueError("the slot exceeds the folder depth limit")
        found = {}
        for entry in _checked_entries(sftp, remote):
            name = prefix + entry.filename
            path = f"{remote}/{entry.filename}"
            if is_directory(entry):
                children = read_directory(path, name + "/")
                if not children:
                    found[name] = {}
                found.update(children)
            else:
                found[name] = _remote_digest(sftp, path)
        return found

    try:
        with closing(client.open_sftp()) as sftp:
            sftp.get_channel().settimeout(timeout)
            return read_directory(program_directory_sftp(slot))
    except Exception as exc:
        raise UploadError("pre_state", "the installed files could not be verified") from exc
