from __future__ import annotations

import errno
import time
from typing import Callable, TypeVar

from . import _platform

T = TypeVar("T")

# ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION.
SHARING_WINERRORS = frozenset({5, 32, 33})
DEFAULT_TIMEOUT_S = 2.0
_FIRST_DELAY_S = 0.005
_MAX_DELAY_S = 0.1


def is_sharing_error(exc: BaseException) -> bool:
    if not isinstance(exc, OSError):
        return False
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror in SHARING_WINERRORS
    # open() on Windows reports all three as EACCES with no winerror.
    return _platform.is_windows() and exc.errno == errno.EACCES


def retry_sharing(fn: Callable[[], T], *, timeout: float = DEFAULT_TIMEOUT_S) -> T:
    deadline = time.monotonic() + timeout
    delay = _FIRST_DELAY_S
    while True:
        try:
            return fn()
        except OSError as exc:
            if not is_sharing_error(exc) or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, _MAX_DELAY_S)
