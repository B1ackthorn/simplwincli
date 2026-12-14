#!/usr/bin/env python3
"""Build one wheel under the repository's explicit reproducible-build epoch."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import gettempdir
from typing import Any, Iterator

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from release.free_space import FreeSpaceError, require_free_space

try:
    import fcntl
except ImportError:  # Windows has no advisory file locks here; builds there are run one at a time.
    fcntl = None


EPOCH_SCHEMA = "simplwin.release-build-epoch/v1"
EPOCH_PATH = Path("release/build_epoch.json")
MIN_EPOCH = 315_532_800  # ZIP's timestamp floor.
MAX_EPOCH = 4_102_444_800
MAX_EPOCH_FILE_BYTES = 4096
# The in-tree build writes build/ under the source root, so builds of one tree take turns.
BUILD_LOCK_PATH = Path("build/.simplwin-wheel-build.lock")


class ReproducibleWheelError(ValueError):
    """The source or reproducible-build contract is invalid."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReproducibleWheelError(f"duplicate build-epoch key: {key}")
        result[key] = value
    return result


def load_source_date_epoch(source_root: str | Path) -> int:
    root = Path(source_root).expanduser().absolute()
    if root.is_symlink() or not root.is_dir():
        raise ReproducibleWheelError("source root must be a regular directory")
    contract = root / EPOCH_PATH
    try:
        metadata = contract.lstat()
    except OSError as exc:
        raise ReproducibleWheelError("build-epoch contract is unavailable") from exc
    if contract.is_symlink() or not contract.is_file():
        raise ReproducibleWheelError("build-epoch contract must be a regular file")
    if metadata.st_size > MAX_EPOCH_FILE_BYTES:
        raise ReproducibleWheelError("build-epoch contract is oversized")
    try:
        value = json.loads(
            contract.read_bytes(), object_pairs_hook=_unique_object
        )
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ReproducibleWheelError("build-epoch contract is invalid JSON") from exc
    if not isinstance(value, dict) or set(value) != {
        "schema_version",
        "source_date_epoch",
    }:
        raise ReproducibleWheelError("build-epoch contract keys disagree")
    if value["schema_version"] != EPOCH_SCHEMA:
        raise ReproducibleWheelError("build-epoch schema is unsupported")
    epoch = value["source_date_epoch"]
    if (
        not isinstance(epoch, int)
        or isinstance(epoch, bool)
        or not MIN_EPOCH <= epoch <= MAX_EPOCH
    ):
        raise ReproducibleWheelError("source_date_epoch is outside the supported range")
    return epoch


@contextmanager
def build_lock(root: Path) -> Iterator[None]:
    if fcntl is None:
        yield
        return
    path = root / BUILD_LOCK_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def _clear_build_staging(build: Path) -> None:
    # setuptools packs everything left in build/lib, so a module the tree no longer has would still ship.
    for staged in (build / "lib", *build.glob("bdist.*")):
        if staged.is_symlink() or staged.is_file():
            staged.unlink()
        elif staged.is_dir():
            shutil.rmtree(staged)


def build_wheel(source_root: str | Path, wheel_dir: str | Path) -> dict[str, Any]:
    root = Path(source_root).expanduser().absolute()
    output = Path(wheel_dir).expanduser().absolute()
    try:
        require_free_space(root, root / "build", output, gettempdir())
    except FreeSpaceError as exc:
        raise ReproducibleWheelError(str(exc)) from exc
    if (root / "build").is_symlink():
        raise ReproducibleWheelError("the source tree's build directory must not be a symlink")
    epoch = load_source_date_epoch(root)
    if output.exists() and (output.is_symlink() or not output.is_dir()):
        raise ReproducibleWheelError("wheel output must be a regular directory")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ReproducibleWheelError("wheel output directory must be empty")

    environment = dict(os.environ)
    environment.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
            "SOURCE_DATE_EPOCH": str(epoch),
        }
    )
    command = [
        sys.executable,
        "-m",
        "pip",
        "wheel",
        "--no-deps",
        "--no-build-isolation",
        "--wheel-dir",
        str(output),
        str(root),
    ]
    with build_lock(root):
        _clear_build_staging(root / "build")
        completed = subprocess.run(
            command,
            cwd=root,
            env=environment,
            check=False,
            text=True,
            capture_output=True,
        )
    if completed.returncode:
        detail = (completed.stderr or completed.stdout)[-4000:]
        raise ReproducibleWheelError(
            f"wheel build exited {completed.returncode}: {detail}"
        )
    wheels = list(output.glob("*.whl"))
    if len(wheels) != 1:
        raise ReproducibleWheelError(f"expected one wheel, found {len(wheels)}")
    wheel = wheels[0]
    payload = wheel.read_bytes()
    return {
        "schema_version": "simplwin.reproducible-wheel-build/v1",
        "source_date_epoch": epoch,
        "wheel": {
            "name": wheel.name,
            "bytes": len(payload),
            "sha256": sha256(payload).hexdigest(),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_root")
    parser.add_argument("wheel_dir")
    args = parser.parse_args(argv)
    try:
        result = build_wheel(args.source_root, args.wheel_dir)
    except ReproducibleWheelError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
