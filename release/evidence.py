from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import compat32
from hashlib import sha256
from io import BytesIO
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import tempfile
import tomllib
from typing import Any, Mapping, Sequence
import unicodedata
from urllib.parse import quote
import zipfile

from jsonschema import Draft202012Validator
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from simplwin_controller.site_profile import SiteProfileError, load_site_profile

try:
    from .build_reproducible_wheel import load_source_date_epoch
    from .free_space import FreeSpaceError, require_free_space
    from .product_boundary import MAX_METADATA_BYTES, WINDOWS_RESERVED_BASENAMES
    from .verify_product_wheel import verify as verify_product_wheel
except ImportError:  # pragma: no cover - direct execution is handled by wrappers
    from build_reproducible_wheel import load_source_date_epoch
    from free_space import FreeSpaceError, require_free_space
    from product_boundary import MAX_METADATA_BYTES, WINDOWS_RESERVED_BASENAMES
    from verify_product_wheel import verify as verify_product_wheel


EVIDENCE_SCHEMA = "simplwin.release-evidence/v1"
SPDX_FILENAME_SUFFIX = ".spdx.json"
PROVENANCE_FILENAME_SUFFIX = ".provenance.json"
MAX_SOURCE_FILES = 20_000
MAX_SOURCE_ENTRIES = 40_000
MAX_SOURCE_FILE_BYTES = 64 * 1024 * 1024
MAX_SOURCE_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_TEXT_CONTRACT_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_SOURCE_PATH_BYTES = 1024
MAX_LOCK_PACKAGES = 512
MAX_LOCK_HASHES_PER_PACKAGE = 1024
REVISION_RE = re.compile(r"[0-9a-f]{40}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
PACKAGE_LINE_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\]+)\s+\\\s*")
HASH_LINE_RE = re.compile(r"\s+--hash=sha256:([0-9a-f]{64})(?:\s+\\)?\s*")

PRODUCT_LOCK_PATH = PurePosixPath("requirements/requirements-product.lock")
PRODUCT_INPUT_PATH = PurePosixPath("requirements/requirements-product.in")
PYPROJECT_PATH = PurePosixPath("pyproject.toml")
PRODUCT_REGISTRY_PATH = PurePosixPath("src/simplwin_controller/data/product_registry.json")
BUILD_EPOCH_PATH = PurePosixPath("release/build_epoch.json")
BUILD_HELPER_PATH = PurePosixPath("release/build_reproducible_wheel.py")
PACKAGED_REGISTRY_PATH = "simplwin_controller/data/product_registry.json"

SPDX_SPEC = "SPDX-2.3"
SPDX_DATA_LICENSE = "CC0-1.0"
IN_TOTO_STATEMENT = "https://in-toto.io/Statement/v1"
SLSA_PREDICATE = "https://slsa.dev/provenance/v1"
BUILD_TYPE_PATH = "build-types/reproducible-python-wheel/v1"
BUILDER_ID_PATH = "builders/local-release-evidence/v1"
CANDIDATE_REFERENCE_PATH = "external-references/pip-candidate-artifact-sha256"
PROPRIETARY = "Proprietary"
SPDX_EXPRESSION_RE = re.compile(r"[A-Za-z0-9.+-]+(?: (?:AND|OR|WITH) [A-Za-z0-9.+-]+)*")
TOOL_ID = "Tool: simplwin-release-evidence/1"


class ReleaseEvidenceError(ValueError):
    """An evidence input, document, or filesystem boundary is invalid."""


def _require_evidence_space(*paths: str | Path) -> None:
    try:
        require_free_space(*paths)
    except FreeSpaceError as exc:
        raise ReleaseEvidenceError(str(exc)) from exc


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseEvidenceError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _canonical_json(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def _sha256(payload: bytes) -> str:
    return sha256(payload).hexdigest()


def _is_within(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _absolute_resolved(path: str | Path, *, must_exist: bool = True) -> Path:
    value = Path(path).expanduser().absolute()
    try:
        return value.resolve(strict=must_exist)
    except OSError as exc:
        raise ReleaseEvidenceError("path cannot be resolved safely") from exc


def _existing_directory(path: str | Path, label: str) -> Path:
    raw = Path(path).expanduser().absolute()
    try:
        metadata = raw.lstat()
    except OSError as exc:
        raise ReleaseEvidenceError(f"{label} is unavailable") from exc
    if raw.is_symlink() or not stat.S_ISDIR(metadata.st_mode):
        raise ReleaseEvidenceError(f"{label} must be a regular non-symlink directory")
    return _absolute_resolved(raw)


def _existing_file(path: str | Path, label: str) -> Path:
    raw = Path(path).expanduser().absolute()
    try:
        metadata = raw.lstat()
    except OSError as exc:
        raise ReleaseEvidenceError(f"{label} is unavailable") from exc
    if raw.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise ReleaseEvidenceError(f"{label} must be a regular non-symlink file")
    return _absolute_resolved(raw)


def _new_output_path(path: str | Path) -> Path:
    raw = Path(path).expanduser().absolute()
    try:
        raw.lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ReleaseEvidenceError(
            "evidence output cannot be inspected safely"
        ) from exc
    else:
        raise ReleaseEvidenceError("evidence output directory must not already exist")
    if _unsafe_component(raw.name):
        raise ReleaseEvidenceError("evidence output directory name is unsafe")
    parent = _existing_directory(raw.parent, "evidence output parent")
    return parent / raw.name


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int]:
    return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns


def _stable_read(path: Path, maximum: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ReleaseEvidenceError(f"{label} cannot be opened safely") from exc
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ReleaseEvidenceError(f"{label} must be a regular non-symlink file")
        if before.st_size > maximum:
            raise ReleaseEvidenceError(f"{label} exceeds its byte limit")
        payload = source.read(maximum + 1)
        after = os.fstat(source.fileno())
    if len(payload) > maximum:
        raise ReleaseEvidenceError(f"{label} exceeds its byte limit")
    if _file_identity(before) != _file_identity(after):
        raise ReleaseEvidenceError(f"{label} changed while being read")
    return payload


def _strict_json(payload: bytes, label: str) -> Any:
    try:
        return json.loads(payload, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ReleaseEvidenceError(f"{label} is not strict JSON") from exc


def _unsafe_component(part: str) -> bool:
    stem = part.split(".", 1)[0].casefold()
    return (
        not part
        or part in {".", ".."}
        or ":" in part
        or part.rstrip(" .") != part
        or any(ord(character) < 32 for character in part)
        or stem in WINDOWS_RESERVED_BASENAMES
    )


def _validate_relative_path(raw: str) -> str:
    if "\\" in raw or "\x00" in raw:
        raise ReleaseEvidenceError("source contains a non-portable path")
    path = PurePosixPath(raw)
    if (
        not raw
        or path.is_absolute()
        or path.as_posix() != raw
        or any(_unsafe_component(part) for part in path.parts)
        or len(raw.encode("utf-8", "surrogatepass")) > MAX_SOURCE_PATH_BYTES
    ):
        raise ReleaseEvidenceError("source contains an unsafe or oversized path")
    return raw


def _run_git(root: Path, args: Sequence[str]) -> bytes:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args],
            check=False,
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReleaseEvidenceError("Git source identity cannot be established") from exc
    if result.returncode:
        raise ReleaseEvidenceError("Git source identity cannot be established")
    return result.stdout


@dataclass(frozen=True)
class SourceFile:
    path: str
    bytes: int
    sha256: str
    executable: bool


@dataclass(frozen=True)
class SourceIdentity:
    revision: str
    revision_verified: bool
    tree_sha256: str
    files: int
    bytes: int
    entries: tuple[SourceFile, ...]


def _source_file(root: Path, relative: str, executable: bool) -> SourceFile:
    relative = _validate_relative_path(relative)
    path = root.joinpath(*PurePosixPath(relative).parts)
    payload = _stable_read(path, MAX_SOURCE_FILE_BYTES, "source member")
    return SourceFile(relative, len(payload), _sha256(payload), executable)


def _export_inventory(
    root: Path,
) -> list[tuple[str, bool, tuple[int, int, int, int]]]:
    inventory: list[tuple[str, bool, tuple[int, int, int, int]]] = []
    visited = 0
    for path in root.rglob("*"):
        visited += 1
        if visited > MAX_SOURCE_ENTRIES:
            raise ReleaseEvidenceError("export source entry count exceeds its limit")
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ReleaseEvidenceError(
                "export source entry cannot be inspected"
            ) from exc
        if stat.S_ISDIR(metadata.st_mode):
            continue
        if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
            raise ReleaseEvidenceError(
                "export source contains an unsupported entry type"
            )
        relative = _validate_relative_path(path.relative_to(root).as_posix())
        inventory.append(
            (
                relative,
                bool(metadata.st_mode & stat.S_IXUSR),
                _file_identity(metadata),
            )
        )
    inventory.sort(key=lambda item: item[0].encode("utf-8"))
    return inventory


def _finish_source_identity(
    entries: list[SourceFile], revision: str, revision_verified: bool
) -> SourceIdentity:
    if not entries or len(entries) > MAX_SOURCE_FILES:
        raise ReleaseEvidenceError("source file count is outside the supported range")
    entries.sort(key=lambda item: item.path.encode("utf-8"))
    folded = [unicodedata.normalize("NFC", item.path).casefold() for item in entries]
    if len(folded) != len(set(folded)):
        raise ReleaseEvidenceError("source contains case/Unicode-colliding paths")
    total = sum(item.bytes for item in entries)
    if total > MAX_SOURCE_TOTAL_BYTES:
        raise ReleaseEvidenceError("source tree exceeds its aggregate byte limit")
    manifest = [
        {
            "bytes": item.bytes,
            "executable": item.executable,
            "path": item.path,
            "sha256": item.sha256,
        }
        for item in entries
    ]
    return SourceIdentity(
        revision=revision,
        revision_verified=revision_verified,
        tree_sha256=_sha256(_canonical_json(manifest)),
        files=len(entries),
        bytes=total,
        entries=tuple(entries),
    )


def source_identity(
    source_root: str | Path,
    *,
    mode: str,
    expected_revision: str | None,
) -> SourceIdentity:
    root = _existing_directory(source_root, "source root")
    if mode not in {"git", "export"}:
        raise ReleaseEvidenceError("source mode must be 'git' or 'export'")
    if expected_revision is not None and not REVISION_RE.fullmatch(expected_revision):
        raise ReleaseEvidenceError("source revision must be lowercase 40-hex")

    entries: list[SourceFile] = []
    total_bytes = 0
    if mode == "git":
        if not (root / ".git").exists():
            raise ReleaseEvidenceError("Git source mode requires repository metadata")
        if _run_git(root, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]):
            raise ReleaseEvidenceError("Git source worktree must be clean")
        revision = (
            _run_git(root, ["rev-parse", "--verify", "HEAD"])
            .decode("ascii", "strict")
            .strip()
        )
        if not REVISION_RE.fullmatch(revision):
            raise ReleaseEvidenceError("Git source revision is unsupported")
        if expected_revision is not None and expected_revision != revision:
            raise ReleaseEvidenceError("Git source revision disagrees with expectation")
        raw_index = _run_git(root, ["ls-files", "--stage", "-z"])
        for record in raw_index.split(b"\0"):
            if not record:
                continue
            try:
                prefix, raw_path = record.split(b"\t", 1)
                mode_text, _object_id, stage = prefix.decode("ascii").split(" ")
                relative = raw_path.decode("utf-8", "strict")
            except (ValueError, UnicodeDecodeError) as exc:
                raise ReleaseEvidenceError("Git index entry is malformed") from exc
            if stage != "0" or mode_text not in {"100644", "100755"}:
                raise ReleaseEvidenceError(
                    "Git source contains an unsupported entry type"
                )
            if len(entries) >= MAX_SOURCE_FILES:
                raise ReleaseEvidenceError("source file count exceeds its limit")
            item = _source_file(root, relative, mode_text == "100755")
            total_bytes += item.bytes
            if total_bytes > MAX_SOURCE_TOTAL_BYTES:
                raise ReleaseEvidenceError(
                    "source tree exceeds its aggregate byte limit"
                )
            entries.append(item)
        if _run_git(root, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]):
            raise ReleaseEvidenceError("Git source changed while being identified")
        final_revision = (
            _run_git(root, ["rev-parse", "--verify", "HEAD"])
            .decode("ascii", "strict")
            .strip()
        )
        if final_revision != revision:
            raise ReleaseEvidenceError(
                "Git source revision changed while being identified"
            )
        if _run_git(root, ["ls-files", "--stage", "-z"]) != raw_index:
            raise ReleaseEvidenceError(
                "Git source index changed while being identified"
            )
        return _finish_source_identity(entries, revision, True)

    if (root / ".git").exists():
        raise ReleaseEvidenceError("export source mode forbids repository metadata")
    if expected_revision is None:
        raise ReleaseEvidenceError("export source mode requires an explicit revision")
    inventory = _export_inventory(root)
    for relative, executable, _identity in inventory:
        if len(entries) >= MAX_SOURCE_FILES:
            raise ReleaseEvidenceError("source file count exceeds its limit")
        item = _source_file(root, relative, executable)
        total_bytes += item.bytes
        if total_bytes > MAX_SOURCE_TOTAL_BYTES:
            raise ReleaseEvidenceError("source tree exceeds its aggregate byte limit")
        entries.append(item)
    if _export_inventory(root) != inventory:
        raise ReleaseEvidenceError("export source changed while being identified")
    return _finish_source_identity(entries, expected_revision, False)


@dataclass(frozen=True)
class LockedPackage:
    name: str
    normalized_name: str
    version: str
    hashes: tuple[str, ...]
    parents: tuple[str, ...]


@dataclass(frozen=True)
class ProductLock:
    packages: tuple[LockedPackage, ...]
    direct_names: tuple[str, ...]
    raw_sha256: str


def _parse_product_input(payload: bytes) -> tuple[tuple[str, str], ...]:
    try:
        lines = payload.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as exc:
        raise ReleaseEvidenceError("product dependency input is not UTF-8") from exc
    result: list[tuple[str, str]] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s]+)", line)
        if match is None:
            raise ReleaseEvidenceError("product dependency input must use exact pins")
        name = canonicalize_name(match.group(1))
        version = str(Version(match.group(2)))
        result.append((name, version))
    if not result or result != sorted(result) or len(result) != len(set(result)):
        raise ReleaseEvidenceError("product dependency input must be unique and sorted")
    return tuple(result)


def parse_product_lock(lock_payload: bytes, input_payload: bytes) -> ProductLock:
    try:
        lines = lock_payload.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as exc:
        raise ReleaseEvidenceError("product lock is not UTF-8") from exc
    direct = _parse_product_input(input_payload)
    direct_map = dict(direct)
    packages: list[LockedPackage] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        match = PACKAGE_LINE_RE.fullmatch(line)
        if match is None:
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                raise ReleaseEvidenceError("product lock contains unsupported syntax")
            index += 1
            continue
        display_name = match.group(1)
        normalized = canonicalize_name(display_name)
        version = str(Version(match.group(2)))
        hashes: list[str] = []
        hash_continuations: list[bool] = []
        parents: list[str] = []
        index += 1
        via_continuation = False
        while index < len(lines) and PACKAGE_LINE_RE.fullmatch(lines[index]) is None:
            child = lines[index]
            hash_match = HASH_LINE_RE.fullmatch(child)
            if hash_match is not None:
                hashes.append(hash_match.group(1))
                hash_continuations.append(child.rstrip().endswith("\\"))
                via_continuation = False
                index += 1
                continue
            stripped = child.strip()
            if not stripped:
                via_continuation = False
            elif stripped == "# via":
                via_continuation = True
            elif stripped.startswith("# via "):
                parents.append(stripped[len("# via ") :])
                via_continuation = False
            elif via_continuation and stripped.startswith("#   "):
                parents.append(stripped[len("#   ") :])
            elif stripped.startswith("#"):
                via_continuation = False
            else:
                raise ReleaseEvidenceError("product lock package block is malformed")
            index += 1
        if not hashes or len(hashes) > MAX_LOCK_HASHES_PER_PACKAGE:
            raise ReleaseEvidenceError(
                "locked package must have bounded SHA-256 hashes"
            )
        if hashes != sorted(set(hashes)):
            raise ReleaseEvidenceError(
                "locked package hashes must be unique and sorted"
            )
        if hash_continuations != [True] * (len(hashes) - 1) + [False]:
            raise ReleaseEvidenceError(
                "locked package hash continuations are malformed"
            )
        normalized_parents: list[str] = []
        for parent in parents:
            if parent == "-r requirements/requirements-product.in":
                normalized_parents.append("__root__")
            elif re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", parent):
                normalized_parents.append(canonicalize_name(parent))
            else:
                raise ReleaseEvidenceError("locked dependency parent is unsupported")
        if normalized_parents != sorted(set(normalized_parents)):
            raise ReleaseEvidenceError(
                "locked dependency parents must be unique and sorted"
            )
        if not normalized_parents:
            raise ReleaseEvidenceError("locked package has no dependency parent")
        packages.append(
            LockedPackage(
                name=display_name,
                normalized_name=normalized,
                version=version,
                hashes=tuple(hashes),
                parents=tuple(normalized_parents),
            )
        )
    if not packages or len(packages) > MAX_LOCK_PACKAGES:
        raise ReleaseEvidenceError(
            "product lock package count is outside the supported range"
        )
    names = [item.normalized_name for item in packages]
    if names != sorted(names) or len(names) != len(set(names)):
        raise ReleaseEvidenceError("product lock packages must be unique and sorted")
    by_name = {item.normalized_name: item for item in packages}
    if set(direct_map) != {
        item.normalized_name for item in packages if "__root__" in item.parents
    }:
        raise ReleaseEvidenceError("product lock roots disagree with dependency input")
    for name, version in direct:
        if by_name[name].version != version:
            raise ReleaseEvidenceError("product lock root version disagrees with input")
    for item in packages:
        for parent in item.parents:
            if parent != "__root__" and parent not in by_name:
                raise ReleaseEvidenceError(
                    "product lock names an absent dependency parent"
                )

    # Local references can all exist even when the dependency graph contains unreachable cycles.
    children: dict[str, set[str]] = {name: set() for name in names}
    for item in packages:
        for parent in item.parents:
            if parent != "__root__":
                children[parent].add(item.normalized_name)
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(name: str) -> None:
        if name in visiting:
            raise ReleaseEvidenceError("product lock dependency graph is cyclic")
        if name in visited:
            return
        visiting.add(name)
        for child in sorted(children[name]):
            visit(child)
        visiting.remove(name)
        visited.add(name)

    for name in sorted(direct_map):
        visit(name)
    if visited != set(names):
        raise ReleaseEvidenceError("product lock contains an unreachable package")
    return ProductLock(
        tuple(packages), tuple(sorted(direct_map)), _sha256(lock_payload)
    )


@dataclass(frozen=True)
class WheelIdentity:
    name: str
    bytes: int
    sha256: str
    project: str
    version: str
    license: str
    requirements: tuple[str, ...]
    product_registry: Mapping[str, Any]
    product_registry_raw: bytes


def _verified_wheel(path: str | Path) -> tuple[WheelIdentity, bytes]:
    wheel = _existing_file(path, "wheel")
    if wheel.suffix != ".whl":
        raise ReleaseEvidenceError("wheel must have a .whl suffix")
    payload = _stable_read(wheel, 64 * 1024 * 1024, "wheel")
    with tempfile.TemporaryDirectory(prefix="simplwin-evidence-wheel-") as temporary:
        copy = Path(temporary) / wheel.name
        copy.write_bytes(payload)
        try:
            verify_product_wheel(copy)
        except ValueError as exc:
            raise ReleaseEvidenceError(
                "wheel fails the native product boundary"
            ) from exc
    try:
        with zipfile.ZipFile(BytesIO(payload)) as archive:
            metadata_names = [
                name
                for name in archive.namelist()
                if name.endswith(".dist-info/METADATA")
            ]
            if len(metadata_names) != 1:
                raise ReleaseEvidenceError(
                    "wheel must contain exactly one METADATA member"
                )
            metadata_raw = archive.read(metadata_names[0])
            registry_raw = archive.read(PACKAGED_REGISTRY_PATH)
    except (KeyError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
        raise ReleaseEvidenceError(
            "verified wheel cannot be read consistently"
        ) from exc
    if len(metadata_raw) > MAX_METADATA_BYTES or len(registry_raw) > MAX_METADATA_BYTES:
        raise ReleaseEvidenceError("wheel evidence member exceeds its byte limit")
    message = BytesParser(policy=compat32).parsebytes(metadata_raw)
    names = message.get_all("Name", [])
    versions = message.get_all("Version", [])
    licenses = message.get_all("License-Expression", []) + message.get_all("License", [])
    if len(names) != 1 or len(versions) != 1 or len(licenses) != 1:
        raise ReleaseEvidenceError(
            "wheel metadata identity fields must occur exactly once"
        )
    project = canonicalize_name(names[0])
    version = str(Version(versions[0]))
    try:
        filename_project, filename_version, _build, _tags = parse_wheel_filename(
            wheel.name
        )
    except ValueError as exc:
        raise ReleaseEvidenceError(
            "wheel filename is not a canonical wheel identity"
        ) from exc
    if (
        project != "simplwincli"
        or canonicalize_name(filename_project) != project
        or str(filename_version) != version
    ):
        raise ReleaseEvidenceError(
            "wheel filename and product metadata identity disagree"
        )
    requirements = tuple(message.get_all("Requires-Dist", []))
    registry = _strict_json(registry_raw, "packaged product registry")
    if not isinstance(registry, dict):
        raise ReleaseEvidenceError("packaged product registry must be an object")
    return (
        WheelIdentity(
            name=wheel.name,
            bytes=len(payload),
            sha256=_sha256(payload),
            project=project,
            version=version,
            license=licenses[0].strip(),
            requirements=requirements,
            product_registry=registry,
            product_registry_raw=registry_raw,
        ),
        payload,
    )


def declared_license(root: Path) -> str:
    """The licence the source tree's pyproject declares: ``Proprietary`` or an SPDX expression."""

    try:
        project = tomllib.loads(
            _required_source_payload(root, PYPROJECT_PATH).decode("utf-8")
        ).get("project", {})
    except (UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise ReleaseEvidenceError("source pyproject.toml cannot be parsed") from exc
    value = project.get("license") if isinstance(project, dict) else None
    if isinstance(value, dict) and set(value) == {"text"}:
        value = value["text"]
    if not isinstance(value, str) or not value.strip():
        raise ReleaseEvidenceError("source pyproject.toml declares no licence text or expression")
    value = value.strip()
    if value.casefold() == PROPRIETARY.casefold():
        return value
    if not SPDX_EXPRESSION_RE.fullmatch(value) or "Ref-" in value:
        raise ReleaseEvidenceError(
            "source licence must be Proprietary or an SPDX expression of listed licences"
        )
    return value


def _validate_wheel_dependencies(wheel: WheelIdentity, lock: ProductLock) -> None:
    declared: dict[str, Requirement] = {}
    for raw in wheel.requirements:
        try:
            requirement = Requirement(raw)
        except Exception as exc:
            raise ReleaseEvidenceError(
                "wheel contains an invalid runtime requirement"
            ) from exc
        if requirement.marker is not None:
            marker = str(requirement.marker)
            if re.fullmatch(r'extra\s*==\s*"[A-Za-z0-9._-]+"', marker):
                # Wheel metadata also lists optional groups that the product runtime lock excludes.
                continue
            raise ReleaseEvidenceError(
                "wheel runtime requirements must be unconditional ranges"
            )
        if requirement.url is not None or requirement.extras:
            raise ReleaseEvidenceError(
                "wheel runtime requirements must be unconditional ranges"
            )
        name = canonicalize_name(requirement.name)
        if name in declared:
            raise ReleaseEvidenceError("wheel repeats a runtime requirement")
        declared[name] = requirement
    if set(declared) != set(lock.direct_names):
        raise ReleaseEvidenceError(
            "wheel runtime requirements disagree with product lock roots"
        )
    by_name = {item.normalized_name: item for item in lock.packages}
    for name, requirement in declared.items():
        if Version(by_name[name].version) not in requirement.specifier:
            raise ReleaseEvidenceError(
                "product lock pin does not satisfy wheel metadata"
            )


def _required_source_payload(root: Path, relative: PurePosixPath) -> bytes:
    return _stable_read(
        root.joinpath(*relative.parts), MAX_TEXT_CONTRACT_BYTES, relative.as_posix()
    )


def _schema(name: str) -> Mapping[str, Any]:
    path = Path(__file__).resolve().parent / "schemas" / name
    value = _strict_json(_stable_read(path, MAX_TEXT_CONTRACT_BYTES, name), name)
    if not isinstance(value, dict):
        raise ReleaseEvidenceError(f"{name} must contain a JSON object")
    return value


def _validate_schema(value: Mapping[str, Any], schema_name: str) -> None:
    schema = _schema(schema_name)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(value), key=lambda item: list(item.path))
    if errors:
        raise ReleaseEvidenceError(
            f"{schema_name} validation failed: {errors[0].message}"
        )


def _timestamp(epoch: int) -> str:
    return (
        datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")
    )


def _package_spdx_id(name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9.-]", "-", name)
    return f"SPDXRef-Package-{safe}"


def _file_material(root: Path, relative: PurePosixPath) -> dict[str, Any]:
    payload = _required_source_payload(root, relative)
    return {
        "name": relative.as_posix(),
        "uri": f"urn:simplwin:source-material:{quote(relative.as_posix(), safe='/')}",
        "digest": {"sha256": _sha256(payload)},
    }


def _tool_versions() -> dict[str, str]:
    versions: dict[str, str] = {
        "python": platform.python_version(),
        "pythonImplementation": platform.python_implementation(),
    }
    for name in ("pip", "setuptools", "wheel"):
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError as exc:
            raise ReleaseEvidenceError(
                f"required build tool version is unavailable: {name}"
            ) from exc
    return versions


def _claims(source: SourceIdentity, reproducible: bool) -> dict[str, bool]:
    return {
        "hermetic": False,
        "reproducibleTwoBuilds": reproducible,
        "signed": False,
        "sourceRevisionVerified": source.revision_verified,
        "transparencyPublished": False,
        "wheelBoundaryVerified": True,
    }


@dataclass(frozen=True)
class EvidenceDocuments:
    spdx_name: str
    spdx: bytes
    provenance_name: str
    provenance: bytes
    receipt: Mapping[str, Any]


def _documents(
    *,
    root: Path,
    source: SourceIdentity,
    wheel: WheelIdentity,
    lock: ProductLock,
    epoch: int,
    reproducible: bool,
    namespace: str,
) -> EvidenceDocuments:
    created = _timestamp(epoch)
    proprietary = wheel.license.casefold() == PROPRIETARY.casefold()
    claims = _claims(source, reproducible)
    root_id = "SPDXRef-Package-simplwincli"
    packages: list[dict[str, Any]] = [
        {
            "SPDXID": root_id,
            "checksums": [{"algorithm": "SHA256", "checksumValue": wheel.sha256}],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": (
                "LicenseRef-Proprietary" if proprietary else wheel.license
            ),
            "name": wheel.project,
            "packageFileName": wheel.name,
            "versionInfo": wheel.version,
        }
    ]
    for item in lock.packages:
        external_refs: list[dict[str, str]] = [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceLocator": (
                    f"pkg:pypi/{quote(item.normalized_name, safe='')}@"
                    f"{quote(item.version, safe='')}"
                ),
                "referenceType": "purl",
            }
        ]
        external_refs.extend(
            {
                "referenceCategory": "OTHER",
                "referenceLocator": digest,
                "referenceType": namespace + CANDIDATE_REFERENCE_PATH,
            }
            for digest in item.hashes
        )
        packages.append(
            {
                "SPDXID": _package_spdx_id(item.normalized_name),
                "downloadLocation": "NOASSERTION",
                "externalRefs": external_refs,
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "name": item.normalized_name,
                "versionInfo": item.version,
            }
        )
    relationships: list[dict[str, str]] = [
        {
            "relatedSpdxElement": root_id,
            "relationshipType": "DESCRIBES",
            "spdxElementId": "SPDXRef-DOCUMENT",
        }
    ]
    for item in lock.packages:
        child = _package_spdx_id(item.normalized_name)
        for parent in item.parents:
            relationships.append(
                {
                    "relatedSpdxElement": child,
                    "relationshipType": "DEPENDS_ON",
                    "spdxElementId": (
                        root_id if parent == "__root__" else _package_spdx_id(parent)
                    ),
                }
            )
    relationships[1:] = sorted(
        relationships[1:],
        key=lambda item: (
            item["spdxElementId"],
            item["relatedSpdxElement"],
            item["relationshipType"],
        ),
    )
    spdx: dict[str, Any] = {
        "SPDXID": "SPDXRef-DOCUMENT",
        "annotations": [
            {
                "annotationDate": created,
                "annotationType": "OTHER",
                "annotator": TOOL_ID,
                "comment": json.dumps(claims, sort_keys=True, separators=(",", ":")),
            }
        ],
        "creationInfo": {"created": created, "creators": [TOOL_ID]},
        "dataLicense": SPDX_DATA_LICENSE,
        "documentNamespace": f"{namespace}spdx/{wheel.sha256}",
        "name": f"simplwincli-{wheel.version}-{wheel.sha256[:16]}",
        "packages": packages,
        "relationships": relationships,
        "spdxVersion": SPDX_SPEC,
    }
    if proprietary:
        spdx["hasExtractedLicensingInfos"] = [
            {
                "extractedText": (
                    "Proprietary. The applicable license terms are not embedded "
                    "in this evidence document."
                ),
                "licenseId": "LicenseRef-Proprietary",
                "name": "Proprietary",
            }
        ]
    _validate_schema(spdx, "spdx-2.3-simplwin-v1.schema.json")
    spdx_bytes = _canonical_json(spdx)
    spdx_name = wheel.name.removesuffix(".whl") + SPDX_FILENAME_SUFFIX

    registry_content_sha = wheel.product_registry.get("content_sha256")
    if not isinstance(registry_content_sha, str) or not SHA256_RE.fullmatch(
        registry_content_sha
    ):
        raise ReleaseEvidenceError("product registry content identity is absent")
    resolved: list[dict[str, Any]] = [
        {
            "name": "source-tree",
            "uri": f"urn:simplwin:source-revision:{source.revision}",
            "digest": {"sha256": source.tree_sha256},
            "annotations": {
                "bytes": source.bytes,
                "files": source.files,
                "revisionVerified": source.revision_verified,
            },
        }
    ]
    resolved.extend(
        _file_material(root, relative)
        for relative in (
            PRODUCT_INPUT_PATH,
            PRODUCT_LOCK_PATH,
            PYPROJECT_PATH,
            PRODUCT_REGISTRY_PATH,
            BUILD_EPOCH_PATH,
            BUILD_HELPER_PATH,
        )
    )
    for item in lock.packages:
        resolved.append(
            {
                "name": item.normalized_name,
                "uri": (
                    f"pkg:pypi/{quote(item.normalized_name, safe='')}@"
                    f"{quote(item.version, safe='')}"
                ),
                "annotations": {"candidateArtifactSha256": list(item.hashes)},
            }
        )
    invocation_material = _canonical_json(
        {
            "epoch": epoch,
            "lock": lock.raw_sha256,
            "revision": source.revision,
            "source": source.tree_sha256,
            "wheel": wheel.sha256,
        }
    )
    provenance: dict[str, Any] = {
        "_type": IN_TOTO_STATEMENT,
        "predicate": {
            "buildDefinition": {
                "buildType": namespace + BUILD_TYPE_PATH,
                "externalParameters": {
                    "sourceDateEpoch": epoch,
                    "sourceRevision": source.revision,
                    "sourceTreeSha256": source.tree_sha256,
                },
                "internalParameters": {
                    "claims": claims,
                    "productLockSha256": lock.raw_sha256,
                    "productRegistryContentSha256": registry_content_sha,
                    "tools": _tool_versions(),
                },
                "resolvedDependencies": resolved,
            },
            "runDetails": {
                "builder": {
                    "id": namespace + BUILDER_ID_PATH,
                    "version": {"simplwinReleaseEvidence": "1"},
                },
                "byproducts": [
                    {
                        "digest": {"sha256": _sha256(spdx_bytes)},
                        "mediaType": "application/spdx+json",
                        "name": spdx_name,
                    }
                ],
                "metadata": {
                    "finishedOn": created,
                    "invocationId": f"urn:sha256:{_sha256(invocation_material)}",
                    "startedOn": created,
                },
            },
        },
        "predicateType": SLSA_PREDICATE,
        "subject": [{"digest": {"sha256": wheel.sha256}, "name": wheel.name}],
    }
    _validate_schema(provenance, "slsa-provenance-v1-simplwin.schema.json")
    provenance_bytes = _canonical_json(provenance)
    provenance_name = wheel.name.removesuffix(".whl") + PROVENANCE_FILENAME_SUFFIX
    receipt = {
        "schema_version": EVIDENCE_SCHEMA,
        "claims": claims,
        "provenance": {
            "bytes": len(provenance_bytes),
            "name": provenance_name,
            "sha256": _sha256(provenance_bytes),
        },
        "source": {
            "bytes": source.bytes,
            "files": source.files,
            "revision": source.revision,
            "revision_verified": source.revision_verified,
            "tree_sha256": source.tree_sha256,
        },
        "spdx": {
            "bytes": len(spdx_bytes),
            "name": spdx_name,
            "sha256": _sha256(spdx_bytes),
        },
        "wheel": {"bytes": wheel.bytes, "name": wheel.name, "sha256": wheel.sha256},
    }
    return EvidenceDocuments(
        spdx_name, spdx_bytes, provenance_name, provenance_bytes, receipt
    )


def build_documents(
    source_root: str | Path,
    wheel_path: str | Path,
    *,
    source_mode: str,
    source_revision: str | None,
    comparison_wheel: str | Path | None = None,
) -> EvidenceDocuments:
    root = _existing_directory(source_root, "source root")
    wheel_path_resolved = _existing_file(wheel_path, "wheel")
    if _is_within(wheel_path_resolved, root):
        raise ReleaseEvidenceError("wheel must be outside the source tree")
    source = source_identity(root, mode=source_mode, expected_revision=source_revision)
    wheel, wheel_payload = _verified_wheel(wheel_path_resolved)
    if wheel.license != declared_license(root):
        raise ReleaseEvidenceError("wheel licence differs from the licence the source declares")
    try:
        namespace = load_site_profile().evidence_namespace
    except SiteProfileError as exc:
        raise ReleaseEvidenceError(f"site profile: {exc}") from exc
    reproducible = False
    if comparison_wheel is not None:
        comparison_path = _existing_file(comparison_wheel, "comparison wheel")
        if _is_within(comparison_path, root):
            raise ReleaseEvidenceError(
                "comparison wheel must be outside the source tree"
            )
        wheel_stat = wheel_path_resolved.stat()
        comparison_stat = comparison_path.stat()
        if comparison_path == wheel_path_resolved or (
            wheel_stat.st_dev,
            wheel_stat.st_ino,
        ) == (comparison_stat.st_dev, comparison_stat.st_ino):
            raise ReleaseEvidenceError(
                "comparison wheel must be a distinct artifact file"
            )
        comparison, comparison_payload = _verified_wheel(comparison_path)
        if comparison.name != wheel.name or comparison_payload != wheel_payload:
            raise ReleaseEvidenceError("comparison wheel is not byte-identical")
        reproducible = True
    input_payload = _required_source_payload(root, PRODUCT_INPUT_PATH)
    lock_payload = _required_source_payload(root, PRODUCT_LOCK_PATH)
    lock = parse_product_lock(lock_payload, input_payload)
    _validate_wheel_dependencies(wheel, lock)
    source_registry = _required_source_payload(root, PRODUCT_REGISTRY_PATH)
    if source_registry != wheel.product_registry_raw:
        raise ReleaseEvidenceError(
            "wheel product registry differs from source registry"
        )
    source_registry_json = _strict_json(source_registry, "source product registry")
    if source_registry_json != wheel.product_registry:
        raise ReleaseEvidenceError("product registry semantic identity disagrees")
    epoch = load_source_date_epoch(root)
    return _documents(
        root=root,
        source=source,
        wheel=wheel,
        lock=lock,
        epoch=epoch,
        reproducible=reproducible,
        namespace=namespace,
    )


def _secure_write_directory(output: Path, documents: EvidenceDocuments) -> None:
    parent = _existing_directory(output.parent, "evidence output parent")
    try:
        output.mkdir(mode=0o700)
    except OSError as exc:
        raise ReleaseEvidenceError(
            "evidence output directory must not already exist"
        ) from exc
    try:
        for name, payload in (
            (documents.spdx_name, documents.spdx),
            (documents.provenance_name, documents.provenance),
        ):
            destination = output / name
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
            descriptor = os.open(destination, flags, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
        # Windows cannot open a directory to flush it.
        for folder in () if os.name == "nt" else (output, parent):
            directory = os.open(folder, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    except Exception:
        for child in output.iterdir():
            if child.is_file() and not child.is_symlink():
                child.unlink()
        output.rmdir()
        raise


def generate_evidence(
    source_root: str | Path,
    wheel_path: str | Path,
    output_dir: str | Path,
    *,
    source_mode: str,
    source_revision: str | None,
    comparison_wheel: str | Path | None = None,
) -> Mapping[str, Any]:
    root = _existing_directory(source_root, "source root")
    output = _new_output_path(output_dir)
    if _is_within(output, root):
        raise ReleaseEvidenceError("evidence output must be outside the source tree")
    _require_evidence_space(output, tempfile.gettempdir())
    documents = build_documents(
        root,
        wheel_path,
        source_mode=source_mode,
        source_revision=source_revision,
        comparison_wheel=comparison_wheel,
    )
    _secure_write_directory(output, documents)
    return documents.receipt


def verify_evidence(
    source_root: str | Path,
    wheel_path: str | Path,
    spdx_path: str | Path,
    provenance_path: str | Path,
    *,
    source_mode: str,
    source_revision: str | None,
    comparison_wheel: str | Path | None = None,
) -> Mapping[str, Any]:
    _require_evidence_space(tempfile.gettempdir())
    expected = build_documents(
        source_root,
        wheel_path,
        source_mode=source_mode,
        source_revision=source_revision,
        comparison_wheel=comparison_wheel,
    )
    spdx = _stable_read(
        _existing_file(spdx_path, "SPDX evidence"), MAX_EVIDENCE_BYTES, "SPDX evidence"
    )
    provenance = _stable_read(
        _existing_file(provenance_path, "provenance evidence"),
        MAX_EVIDENCE_BYTES,
        "provenance evidence",
    )
    if Path(spdx_path).name != expected.spdx_name or spdx != expected.spdx:
        raise ReleaseEvidenceError("SPDX evidence does not match reconstructed truth")
    if (
        Path(provenance_path).name != expected.provenance_name
        or provenance != expected.provenance
    ):
        raise ReleaseEvidenceError(
            "provenance evidence does not match reconstructed truth"
        )
    spdx_json = _strict_json(spdx, "SPDX evidence")
    provenance_json = _strict_json(provenance, "provenance evidence")
    if not isinstance(spdx_json, dict) or not isinstance(provenance_json, dict):
        raise ReleaseEvidenceError("release evidence documents must be JSON objects")
    _validate_schema(spdx_json, "spdx-2.3-simplwin-v1.schema.json")
    _validate_schema(provenance_json, "slsa-provenance-v1-simplwin.schema.json")
    return {
        **expected.receipt,
        "schema_version": "simplwin.release-evidence-verification/v1",
        "success": True,
    }
