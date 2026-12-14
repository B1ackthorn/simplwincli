"""The test-build marker survives in the lock and in the System Name reported by progcomments."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any
import zipfile

TIMER_PROFILE_SNAPSHOT_ROLE = "timer-profile"
TIMER_PROFILE_ASSET_KIND = "timer-profile-attestation"
TIMER_PROFILE_ASSET_SUFFIX = "/timer-profile/attestation"

TEST_BUILD_CLASSIFICATION = "lab"

TEST_BUILD_SYSTEM_NAME_PREFIX = "SIMPLWIN-TIMER-TEST "
_MARKER = re.compile(re.escape(TEST_BUILD_SYSTEM_NAME_PREFIX) + r"([0-9a-f]{12})")
_HD_OBJECT = re.compile(rb"\[(\r?\n)ObjTp=Hd\r?\n.*?^\]", re.DOTALL | re.MULTILINE)
_CLIENT_NAME = re.compile(rb"^CltNm=([^\r\n]*)(\r?\n)", re.MULTILINE)
_SYSTEM_NAME_LINE = re.compile(r"^\s*System Name:[ \t]*(.*?)[ \t]*$", re.MULTILINE)
# Program comments occur at the start of the compiled .bin.
MAX_MARKER_SCAN_BYTES = 1024 * 1024


class TimerProfileLoadRefused(ValueError):
    code = "TIMER-PROFILE-TEST-BUILD-REFUSED"


def _is_attestation(asset: Any, store: Any) -> bool:
    if asset.asset_id.endswith(TIMER_PROFILE_ASSET_SUFFIX):
        return True
    if store is None:
        return False
    from simplwin_assets.store import AssetNotFoundError

    try:
        descriptor = store.get_asset(asset.asset_id, asset.version)
    except AssetNotFoundError:
        return False
    return descriptor.kind == TIMER_PROFILE_ASSET_KIND


def lock_timer_profile(lock: Any, *, store: Any = None) -> dict[str, Any] | None:
    """The asset kind identifies a test build even when its lock uses a different asset ID."""

    assets = [asset for asset in lock.assets if _is_attestation(asset, store)]
    if not assets:
        return None
    if len(assets) != 1:
        raise ValueError("project lock carries more than one timer-profile attestation")
    asset = assets[0]
    return {
        "test_build": True,
        "asset_id": asset.asset_id,
        "version": asset.version,
        "sha256": asset.sha256,
    }


def timer_test_system_name(profile_sha256: str) -> str:
    return f"{TEST_BUILD_SYSTEM_NAME_PREFIX}{profile_sha256[:12]}"


def _system_name_marker(value: str) -> dict[str, Any] | None:
    match = _MARKER.search(value)
    if match is None:
        return None
    return {"test_build": True, "system_name": match.group(0)}


def _header(source: bytes) -> re.Match[bytes]:
    headers = list(_HD_OBJECT.finditer(source))
    if len(headers) != 1:
        raise ValueError(f"source must hold exactly one Hd object, found {len(headers)}")
    return headers[0]


def source_timer_profile(source: bytes) -> dict[str, Any] | None:
    header = _header(source).group(0)
    names = _CLIENT_NAME.findall(header)
    if len(names) > 1:
        raise ValueError("source header names CltNm more than once")
    if not names:
        return None
    return _system_name_marker(names[0][0].decode("latin-1"))


def mark_test_source(source: bytes, system_name: str) -> bytes:
    if _MARKER.fullmatch(system_name) is None:
        raise ValueError("system_name is not a reserved test-build System Name")
    header = _header(source)
    block = header.group(0)
    names = list(_CLIENT_NAME.finditer(block))
    if len(names) > 1:
        raise ValueError("source header names CltNm more than once")
    value = system_name.encode("latin-1")
    if names:
        name = names[0]
        block = block[: name.start(1)] + value + block[name.end(1) :]
    else:
        newline = header.group(1)
        block = block[:-1] + b"CltNm=" + value + newline + b"]"
    return source[: header.start()] + block + source[header.end() :]


def archive_timer_profile(archive: str | Path) -> dict[str, Any] | None:
    """Raise on an unreadable archive so a missing marker cannot be inferred from a failed read."""

    found: set[str] = set()
    try:
        with zipfile.ZipFile(archive) as bundle:
            for info in bundle.infolist():
                if not info.filename.replace("\\", "/").lower().endswith(".bin"):
                    continue
                with bundle.open(info) as member:
                    head = member.read(MAX_MARKER_SCAN_BYTES)
                for text in (head.decode("utf-16-le", "replace"), head.decode("latin-1")):
                    found.update(match.group(0) for match in _MARKER.finditer(text))
                # A .bin is UTF-16 from an even or an odd offset.
                found.update(
                    match.group(0)
                    for match in _MARKER.finditer(head[1:].decode("utf-16-le", "replace"))
                )
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise ValueError(f"the archive cannot be read for a test-build marker: {exc}") from exc
    if not found:
        return None
    if len(found) != 1:
        raise ValueError("the archive carries more than one test-build marker")
    return {"test_build": True, "system_name": found.pop()}


def running_build(text: str) -> bool | None:
    """Whether a console report names a test build: ``None`` if it names no System Name."""

    names = _SYSTEM_NAME_LINE.findall(text)
    if not names:
        return None
    return any(_system_name_marker(name) is not None for name in names)


def running_timer_profile(text: str) -> dict[str, Any] | None:
    for name in _SYSTEM_NAME_LINE.findall(text):
        marker = _system_name_marker(name)
        if marker is not None:
            return marker
    return None


def _load_lock(lock: Any) -> Any:
    if lock is None or hasattr(lock, "assets"):
        return lock
    from .contracts import ProjectLock

    return ProjectLock.load(Path(lock))


def _load_store(store: Any) -> Any:
    if store is None or hasattr(store, "get_asset"):
        return store
    from simplwin_assets import AssetStore

    return AssetStore(store)


def refuse_test_build_load(
    *,
    classification: str,
    archive: str | Path | None = None,
    lock: Any = None,
    store: Any = None,
    source: bytes | str | Path | None = None,
) -> dict[str, Any] | None:
    """Any test marker in the lock, source or archive restricts loading to a lab target."""

    lab = classification == TEST_BUILD_CLASSIFICATION
    marker: dict[str, Any] = {}
    try:
        if lock is not None:
            marker.update(lock_timer_profile(_load_lock(lock), store=_load_store(store)) or {})
        if archive is not None:
            marker.update(archive_timer_profile(archive) or {})
        if source is not None:
            raw = source if isinstance(source, bytes) else Path(source).read_bytes()
            marker.update(source_timer_profile(raw) or {})
    except (OSError, ValueError) as exc:
        if lab:
            raise
        raise TimerProfileLoadRefused(
            f"a {classification!r} target is refused a program whose test-build "
            f"marker cannot be read: {exc}"
        ) from exc
    if marker and not lab:
        raise TimerProfileLoadRefused(
            f"a timer-profile test build may not load onto a {classification!r} "
            "target; only a lab target accepts one"
        )
    return marker or None
