"""The live SSH transport, imported on first use so a missing paramiko is a named refusal, not a traceback."""

from __future__ import annotations

import importlib
from types import ModuleType
from typing import Any


TRANSPORT_MODULE = "paramiko"
TRANSPORT_REQUIREMENT = "paramiko>=5,<6"
TRANSPORT_UNAVAILABLE_STAGE = "transport_unavailable"


class UploadError(Exception):
    def __init__(self, fail_stage: str, fail_reason: str) -> None:
        super().__init__(fail_reason)
        self.fail_stage = fail_stage
        self.fail_reason = fail_reason


class TransportUnavailableError(UploadError, RuntimeError):
    def __init__(self, detail: str) -> None:
        super().__init__(
            TRANSPORT_UNAVAILABLE_STAGE,
            f"the live SSH transport is unavailable in this environment: {detail}. "
            f"Install the product's declared dependency closure "
            f"({TRANSPORT_REQUIREMENT}); for a release profile, "
            f"`pip install --require-hashes -r requirements/requirements-product.lock`. "
            f"Offline commands in this domain do not need it.",
        )
        self.detail = detail


def require_transport() -> ModuleType:
    try:
        return importlib.import_module(TRANSPORT_MODULE)
    except ImportError as exc:
        raise TransportUnavailableError(str(exc)) from exc


def transport_available() -> bool:
    try:
        require_transport()
    except TransportUnavailableError:
        return False
    return True


class _LazyTransport(ModuleType):
    def __init__(self) -> None:
        super().__init__(TRANSPORT_MODULE, __doc__)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return getattr(require_transport(), name)


paramiko = _LazyTransport()
