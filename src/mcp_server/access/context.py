"""Request-scoped principal, corpus, output and live target checks."""

from __future__ import annotations

import contextvars
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator

from . import errors
from .documents import read_target
from .errors import AccessDenied
from .tokens import Principal

MAX_RECORDED_REFERENCES = 64

REQUEST_METADATA: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "simplwin_mcp_request", default=None
)


def request_metadata() -> dict[str, Any]:
    return dict(REQUEST_METADATA.get() or {})


@dataclass
class AccessContext:
    principal: Principal
    corpus: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    slots: list[str] = field(default_factory=list)
    truncated: bool = False
    outcome_summary: dict[str, Any] = field(default_factory=dict)

    def _record(self, bucket: list[str], value: str) -> None:
        if value in bucket:
            return
        if len(bucket) >= MAX_RECORDED_REFERENCES:
            self.truncated = True
            return
        bucket.append(value)

    def require_corpus(self, relative_posix: str) -> str:
        if not self.principal.grant.permits_corpus(relative_posix):
            raise AccessDenied(
                errors.CORPUS_NOT_GRANTED,
                "the requested path is outside this identity's authorized corpus",
            )
        self._record(self.corpus, relative_posix)
        return relative_posix

    def permits_corpus(self, relative_posix: str) -> bool:
        return self.principal.grant.permits_corpus(relative_posix)

    @property
    def output_namespace(self) -> str:
        return self.principal.grant.output_namespace

    def note_output(self, name: str) -> None:
        self._record(self.outputs, str(name))

    def require_target(self, host: str, *, home_logs: bool = False, home_log_refresh: bool = False) -> str:
        host = str(host).strip()
        grant = self.principal.grant
        allowed = (grant.permits_home_logs(host, refresh=home_log_refresh)
                   if home_logs or home_log_refresh else grant.permits_target(host))
        if not allowed:
            raise AccessDenied(
                errors.TARGET_NOT_GRANTED,
                "the requested host is outside this identity's authorized targets",
            )
        self._record(self.targets, host)
        return host

    def require_slot(self, host: str, slot: int) -> int:
        host = str(host).strip()
        if not self.principal.grant.permits_slot(host, slot):
            raise AccessDenied(
                errors.SLOT_NOT_GRANTED,
                "the requested program slot is outside this identity's "
                "authorized slots on that target",
            )
        self._record(self.slots, f"{host}#{int(slot)}")
        return int(slot)

    def touched(self) -> dict[str, Any]:
        return {
            "corpus": list(self.corpus),
            "outputs": list(self.outputs),
            "targets": list(self.targets),
            "slots": list(self.slots),
            "truncated": self.truncated,
        }


_CURRENT: contextvars.ContextVar[AccessContext | None] = contextvars.ContextVar(
    "simplwin_mcp_access_current", default=None
)


def current() -> AccessContext | None:
    return _CURRENT.get()


def bind(principal: Principal) -> tuple[AccessContext, Any]:
    context = AccessContext(principal=principal)
    return context, _CURRENT.set(context)


def unbind(token: Any) -> None:
    _CURRENT.reset(token)


def relative_to_root(path: Path, root: Path) -> str:
    relative = path.relative_to(root)
    return "" if str(relative) == "." else PurePosixPath(relative).as_posix()


def require_corpus_path(path: Path, programs_root: Path) -> Path:
    """Confine one already-root-confined programs path to the granted corpus."""

    context = current()
    if context is None:
        return path
    context.require_corpus(relative_to_root(path, programs_root))
    return path


def permits_corpus_path(path: Path, programs_root: Path) -> bool:
    """Predicate form, for enumeration. Never records and never raises."""

    context = current()
    if context is None:
        return True
    try:
        return context.permits_corpus(relative_to_root(path, programs_root))
    except ValueError:
        return False


def iter_visible(paths: Iterable[Path], programs_root: Path) -> Iterator[Path]:
    for path in paths:
        if permits_corpus_path(path, programs_root):
            yield path


def output_root(configured: Path) -> Path:
    """An authenticated identity's output root is its own namespace directory inside the configured one."""

    context = current()
    if context is None:
        return configured
    root = configured / context.output_namespace
    if root.is_symlink():
        # A symlink here would move the root used by every later containment check.
        raise AccessDenied(
            errors.OUTPUT_NOT_GRANTED,
            "this identity's output namespace is a symlink, not a directory",
        )
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def note_output_path(path: Path, name: str) -> Path:
    context = current()
    if context is not None:
        context.note_output(name)
    return path


def require_target_host(host: str, *, home_logs: bool = False, home_log_refresh: bool = False) -> str:
    """Confine one already-allowlisted host to the granted targets."""

    context = current()
    if context is None:
        if home_log_refresh:
            raise AccessDenied(errors.TARGET_NOT_GRANTED, "Home log refresh requires an explicit target grant")
        return host
    if home_log_refresh:
        return context.require_target(host, home_logs=True, home_log_refresh=True)
    return context.require_target(host, home_logs=True) if home_logs else context.require_target(host)


def require_document_target(path: Path) -> Path:
    """Check every target and slot the document declares against the grant, before any connection."""

    context = current()
    if context is None:
        return path
    hosts, slots = read_target(path)
    for host in sorted(hosts):
        context.require_target(host)
        for slot in sorted(slots):
            context.require_slot(host, slot)
    return path
