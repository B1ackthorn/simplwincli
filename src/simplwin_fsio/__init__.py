"""Portable file and process primitives with only standard-library dependencies."""

from ._sharing import SHARING_WINERRORS, is_sharing_error, retry_sharing
from .files import canonical_directory, create_exclusive, publish_new, sync_dir, sync_file, write_atomic
from .locking import FileLock, LockTimeout, lock_held, lock_path_for, sidecar_lock_path
from .modes import group_other_bits
from .names import windows_cannot_store
from .process import pid_alive

__all__ = [
    "FileLock",
    "LockTimeout",
    "SHARING_WINERRORS",
    "canonical_directory",
    "create_exclusive",
    "group_other_bits",
    "is_sharing_error",
    "lock_held",
    "lock_path_for",
    "pid_alive",
    "publish_new",
    "retry_sharing",
    "sidecar_lock_path",
    "sync_dir",
    "sync_file",
    "windows_cannot_store",
    "write_atomic",
]
