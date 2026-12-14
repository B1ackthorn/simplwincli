"""Create private evidence without replacing files from another run."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .files import write_atomic


def check_outputs(*paths: str | Path | None, plain=(), reserved_directory: str | Path | None = None) -> None:
    destinations = []
    for path in paths:
        if path is not None:
            destinations.extend((Path(path), Path(str(path) + ".sha256")))
    destinations.extend(Path(path) for path in plain if path is not None)
    reserved = Path(reserved_directory).resolve() if reserved_directory is not None else None
    seen = set()
    for destination in destinations:
        if destination.is_symlink() or destination.is_junction() or destination.exists():
            raise FileExistsError("evidence file or digest already exists", str(destination))
        target = destination.resolve()
        if any(target == other or target in other.parents or other in target.parents for other in seen):
            raise ValueError("evidence destinations overlap")
        if reserved is not None and (target == reserved or reserved in target.parents or target in reserved.parents):
            raise ValueError("keep evidence outside the preserve directory")
        parent = target.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        if (destination.parent.is_symlink() or destination.parent.is_junction()
                or not parent.is_dir() or not os.access(parent, os.W_OK | os.X_OK)):
            raise ValueError("evidence needs a writable directory")
        seen.add(target)


def write_evidence(path: str | Path, payload: bytes) -> Path:
    target = Path(path)
    check_outputs(target)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    checksum = hashlib.sha256(payload).hexdigest().encode("ascii") + b"\n"
    write_atomic(target, payload, expect_new=True)
    write_atomic(target.with_name(target.name + ".sha256"), checksum, expect_new=True)
    return target
