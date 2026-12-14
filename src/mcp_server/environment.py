"""The hash-locked FastMCP runtime environment shared by the launchers and CI."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import uuid
from pathlib import Path
from typing import Iterator

from simplwin_fsio import FileLock, LockTimeout

ROOT = Path(__file__).resolve().parents[1]
LOCK_PATH = ROOT / "mcp_server" / "requirements.lock"
LOCK_MARKER_NAME = ".simplwincli-lock-sha256"
ABI_MARKER_NAME = ".simplwincli-python-abi.json"


def lock_digest(lock_path: Path = LOCK_PATH) -> str:
    return hashlib.sha256(lock_path.read_bytes()).hexdigest()


#: A long-lived server can keep its verified environment outside temporary storage.
ENV_PARENT_VAR = "SIMPLWIN_FASTMCP_ENV_PARENT"


def python_abi() -> dict[str, str]:
    return {
        "implementation": sys.implementation.name,
        "cache_tag": sys.implementation.cache_tag or "",
        "soabi": sysconfig.get_config_var("SOABI") or "",
        "platform": sysconfig.get_platform(),
    }


def env_dir(digest: str) -> Path:
    parent = os.environ.get(ENV_PARENT_VAR) or tempfile.gettempdir()
    abi = hashlib.sha256(json.dumps(python_abi(), sort_keys=True).encode()).hexdigest()
    return Path(parent) / f"simplwincli-fastmcp-env-{digest[:16]}-{abi[:16]}"


def _require_private(target: Path) -> None:
    """The default parent is the shared temporary directory, where another account can plant this name first."""

    if not hasattr(os, "geteuid"):
        return
    try:
        info = target.lstat()
    except FileNotFoundError:
        return
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022:
        raise ValueError(
            f"FastMCP environment {target} is owned by another account or writable by others; "
            f"remove it or set {ENV_PARENT_VAR} to a directory only this account can write"
        )


def _ready(target: Path, digest: str) -> bool:
    if target.is_symlink():
        raise ValueError("FastMCP environment must not be a symlink")
    _require_private(target)
    try:
        return (
            (target / LOCK_MARKER_NAME).read_text().strip() == digest
            and json.loads((target / ABI_MARKER_NAME).read_text()) == python_abi()
        )
    except (OSError, ValueError):
        return False


@contextlib.contextmanager
def _install_lease(path: Path) -> Iterator[None]:
    lease = FileLock(path, timeout=300)
    try:
        lease.acquire()
    except LockTimeout:
        raise RuntimeError("FastMCP environment installation is still in progress") from None
    try:
        yield
    finally:
        lease.release()


def ensure_environment(digest: str, *, lock_path: Path = LOCK_PATH) -> Path:
    """Publish a complete environment once per dependency lock and Python ABI."""

    target = env_dir(digest)
    if lock_digest(lock_path) != digest:
        raise ValueError("FastMCP requirements changed; recompute the lock digest")
    if _ready(target, digest):
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    with _install_lease(target.with_suffix(".install-lock")):
        if _ready(target, digest):
            return target
        staged = Path(tempfile.mkdtemp(prefix=f".{target.name}.install-", dir=target.parent))
        try:
            argv = [
                sys.executable, "-m", "pip", "install", "--require-hashes", "--no-input",
                "--disable-pip-version-check", "--target", str(staged), "-r", str(lock_path),
            ]
            result = subprocess.run(argv, cwd=ROOT, stdout=sys.stderr, stderr=sys.stderr, timeout=300)
            if result.returncode != 0:
                raise SystemExit(
                    "FastMCP dependency installation failed for "
                    f"{lock_path} (pip exit {result.returncode})"
                )
            (staged / LOCK_MARKER_NAME).write_text(digest + "\n", encoding="utf-8")
            (staged / ABI_MARKER_NAME).write_text(json.dumps(python_abi(), sort_keys=True) + "\n")
            if target.exists():
                target.rename(target.with_name(f".{target.name}.invalid-{uuid.uuid4().hex}"))
            staged.rename(target)
        finally:
            if staged.exists():
                shutil.rmtree(staged)
    return target


def run_server(env: dict[str, str]) -> int:
    argv = [sys.executable, "-P"]
    if sys.platform == "win32":
        # Windows exec returns before the server exits, and pywin32 needs its installed .pth file.
        locked_site = env["PYTHONPATH"].split(os.pathsep, 1)[0]
        startup = (
            "import runpy, site, sys\n"
            "site.addsitedir(sys.argv.pop(1))\n"
            "runpy.run_module('mcp_server.simpl_mcp', run_name='__main__', alter_sys=True)"
        )
        return subprocess.run([*argv, "-c", startup, locked_site], env=env).returncode
    os.execve(sys.executable, [*argv, "-m", "mcp_server.simpl_mcp"], env)
    return 0
