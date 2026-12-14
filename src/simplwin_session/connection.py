from __future__ import annotations

import threading
import time
from typing import Any, Callable

from .lease import SessionLeaseError

MAX_CONNECTION_ATTEMPTS = 5
RETRY_COOLDOWN_SECONDS = 30 * 60


class SessionActorError(SessionLeaseError):
    """A session cannot safely perform the requested operation."""


class SessionAuthenticationRefused(SessionActorError):
    """Authentication was rejected; this connection factory is terminal."""

    code = "SESSION-AUTH-REFUSED"


class SessionConnectionFailed(SessionActorError):
    code = "SESSION-CONNECTION-FAILED"


class SessionReconnectBlocked(SessionActorError):
    def __init__(self, code: str, message: str, *, retry_after_seconds: float = 0):
        super().__init__(message)
        self.code = code
        self.retry_after_seconds = retry_after_seconds


class ConnectionFactory:
    def __init__(
        self, factory: Callable[[], Any], *, clock: Callable[[], float] = time.monotonic,
        max_attempts: int = MAX_CONNECTION_ATTEMPTS,
    ) -> None:
        if type(max_attempts) is not int or not 1 <= max_attempts <= MAX_CONNECTION_ATTEMPTS:
            raise ValueError(f"max_attempts must be from 1 through {MAX_CONNECTION_ATTEMPTS}")
        self._max_attempts = max_attempts
        self._factory = factory
        self._clock = clock
        self._lock = threading.RLock()
        self.attempt_count = 0
        self.failure_count = 0
        self.authentication_refused = False
        self._retry_at = 0.0

    def check_available(self) -> None:
        with self._lock:
            if self.authentication_refused:
                raise SessionAuthenticationRefused(
                    "authentication was refused; further login attempts are disabled"
                )
            if self.attempt_count >= self._max_attempts:
                raise SessionReconnectBlocked(
                    "SESSION-ATTEMPT-LIMIT",
                    f"connection attempt limit reached ({self._max_attempts})",
                )
            remaining = self._retry_at - self._clock()
            if remaining > 0:
                raise SessionReconnectBlocked(
                    "SESSION-RETRY-COOLDOWN",
                    f"connection retry requires another {remaining:.0f} seconds",
                    retry_after_seconds=remaining,
                )

    def record_failure(self, *, authentication: bool = False) -> None:
        with self._lock:
            self.failure_count += 1
            self.authentication_refused |= authentication
            self._retry_at = self._clock() + RETRY_COOLDOWN_SECONDS

    def __call__(self) -> Any:
        with self._lock:
            self.check_available()
            self.attempt_count += 1
            try:
                return self._factory()
            except BaseException as exc:
                self.record_failure(
                    authentication=isinstance(exc, SessionAuthenticationRefused)
                )
                raise


def bounded_factory(
    factory: Callable[[], Any], *, clock: Callable[[], float] = time.monotonic
) -> ConnectionFactory:
    if isinstance(factory, ConnectionFactory):
        return factory
    return ConnectionFactory(factory, clock=clock)
