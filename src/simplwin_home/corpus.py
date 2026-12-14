from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

from simplwin_assets.models import (
    canonical_json,
    require_digest,
    require_identifier,
    require_logical_path,
)


HOME_CORPUS_SCHEMA = "simplwin.home-corpus/v1"
HOME_REPORT_SCHEMA = "simplwin.home-corpus-report/v1"
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_PACKAGE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_EXACT_VERSION = re.compile(r"^[0-9]+(?:\.[0-9A-Za-z-]+){1,4}(?:\+[0-9A-Za-z.-]+)?$")
_BINDING = re.compile(r"\{([A-Za-z][A-Za-z0-9_.-]{0,127})\}")
_TRANSLATION = re.compile(r"\^([A-Za-z][A-Za-z0-9_.-]{0,127})")
_COMMAND = re.compile(r"command:([A-Za-z][A-Za-z0-9_.-]{0,127})")


class HomeCorpusError(ValueError):
    """The corpus contract or pinned source tree is invalid."""


def _object(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise HomeCorpusError(f"{label} must be an object with string keys")
    return value


def _exact(value: Mapping[str, Any], keys: set[str], label: str) -> None:
    if set(value) != keys:
        raise HomeCorpusError(
            f"{label} keys disagree; missing={sorted(keys - set(value))}, "
            f"extra={sorted(set(value) - keys)}"
        )


def _safe_repository(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise HomeCorpusError("repository must be a bounded URI")
    if any(character in value for character in "\x00\r\n"):
        raise HomeCorpusError("repository must be one line")
    parsed = urlsplit(value)
    if parsed.query or parsed.fragment or parsed.password is not None:
        raise HomeCorpusError("repository must not contain credentials, query, or fragment")
    if parsed.scheme not in {"https", "ssh", "forgejo"}:
        raise HomeCorpusError("repository scheme must be https, ssh, or forgejo")
    if not parsed.hostname:
        raise HomeCorpusError("repository URI requires a host")
    if parsed.username not in {None, "git"}:
        raise HomeCorpusError("repository URI may only contain the conventional git user")
    return value


@dataclass(frozen=True)
class DependencyLock:
    target_path: str
    bundle_path: str
    sha256: str

    def __post_init__(self) -> None:
        require_logical_path(self.target_path)
        require_logical_path(self.bundle_path)
        require_digest(self.sha256)
        if not self.target_path.endswith("/packages.lock.json"):
            raise HomeCorpusError("dependency lock target must end with packages.lock.json")
        if not self.bundle_path.endswith(".json"):
            raise HomeCorpusError("dependency lock bundle must be JSON")

    def to_dict(self) -> dict[str, str]:
        return {
            "target_path": self.target_path,
            "bundle_path": self.bundle_path,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DependencyLock":
        _exact(value, {"target_path", "bundle_path", "sha256"}, "dependency lock")
        return cls(
            target_path=str(value.get("target_path", "")),
            bundle_path=str(value.get("bundle_path", "")),
            sha256=str(value.get("sha256", "")),
        )


@dataclass(frozen=True)
class HomeCorpusContract:
    corpus_id: str
    repository: str
    commit: str
    subdirectory: str
    project_file: str
    metadata_file: str
    ui_file: str
    translations_file: str
    driver_sources: tuple[str, ...]
    required_packages: Mapping[str, str]
    dependency_locks: tuple[DependencyLock, ...]

    def __post_init__(self) -> None:
        require_identifier(self.corpus_id, "corpus_id")
        _safe_repository(self.repository)
        if not _COMMIT.fullmatch(self.commit):
            raise HomeCorpusError("commit must be a full lowercase Git SHA-1")
        require_logical_path(self.subdirectory)
        for path in (
            self.project_file,
            self.metadata_file,
            self.ui_file,
            self.translations_file,
            *self.driver_sources,
        ):
            require_logical_path(path)
        if not self.driver_sources:
            raise HomeCorpusError("driver_sources must not be empty")
        if not self.required_packages:
            raise HomeCorpusError("required_packages must not be empty")
        for package_id, version in self.required_packages.items():
            if not _PACKAGE_ID.fullmatch(package_id):
                raise HomeCorpusError("required package ID is invalid")
            if not _EXACT_VERSION.fullmatch(version) or any(ch in version for ch in "*[](),"):
                raise HomeCorpusError("required package versions must be exact")
        if not self.dependency_locks:
            raise HomeCorpusError("dependency_locks must not be empty")
        targets = [item.target_path.casefold() for item in self.dependency_locks]
        bundles = [item.bundle_path.casefold() for item in self.dependency_locks]
        if len(targets) != len(set(targets)) or len(bundles) != len(set(bundles)):
            raise HomeCorpusError("dependency lock paths must be unique")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": HOME_CORPUS_SCHEMA,
            "corpus_id": self.corpus_id,
            "source": {
                "repository": self.repository,
                "commit": self.commit,
                "subdirectory": self.subdirectory,
            },
            "project": {
                "project_file": self.project_file,
                "metadata_file": self.metadata_file,
                "ui_file": self.ui_file,
                "translations_file": self.translations_file,
                "driver_sources": list(self.driver_sources),
            },
            "required_packages": dict(sorted(self.required_packages.items())),
            "dependency_locks": [item.to_dict() for item in self.dependency_locks],
        }

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HomeCorpusContract":
        _exact(
            value,
            {
                "schema_version",
                "corpus_id",
                "source",
                "project",
                "required_packages",
                "dependency_locks",
            },
            "home corpus",
        )
        if value.get("schema_version") != HOME_CORPUS_SCHEMA:
            raise HomeCorpusError(f"schema_version must be {HOME_CORPUS_SCHEMA}")
        source = _object(value.get("source"), "source")
        project = _object(value.get("project"), "project")
        packages = _object(value.get("required_packages"), "required_packages")
        raw_locks = value.get("dependency_locks")
        _exact(source, {"repository", "commit", "subdirectory"}, "source")
        _exact(
            project,
            {
                "project_file",
                "metadata_file",
                "ui_file",
                "translations_file",
                "driver_sources",
            },
            "project",
        )
        raw_sources = project.get("driver_sources")
        if not isinstance(raw_sources, Sequence) or isinstance(raw_sources, (str, bytes)):
            raise HomeCorpusError("driver_sources must be an array")
        if any(not isinstance(item, str) for item in raw_sources):
            raise HomeCorpusError("driver_sources must contain strings")
        if any(not isinstance(key, str) or not isinstance(item, str) for key, item in packages.items()):
            raise HomeCorpusError("required_packages must contain string pairs")
        if not isinstance(raw_locks, Sequence) or isinstance(raw_locks, (str, bytes)):
            raise HomeCorpusError("dependency_locks must be an array")
        return cls(
            corpus_id=str(value.get("corpus_id", "")),
            repository=str(source.get("repository", "")),
            commit=str(source.get("commit", "")),
            subdirectory=str(source.get("subdirectory", "")),
            project_file=str(project.get("project_file", "")),
            metadata_file=str(project.get("metadata_file", "")),
            ui_file=str(project.get("ui_file", "")),
            translations_file=str(project.get("translations_file", "")),
            driver_sources=tuple(raw_sources),
            required_packages=dict(packages),
            dependency_locks=tuple(
                DependencyLock.from_dict(_object(item, "dependency lock"))
                for item in raw_locks
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "HomeCorpusContract":
        document = Path(path).expanduser().absolute()
        if document.is_symlink() or not document.is_file():
            raise HomeCorpusError("corpus contract must be a regular non-symlink file")
        if document.stat().st_size > 1024 * 1024:
            raise HomeCorpusError("corpus contract exceeds 1 MiB")
        try:
            value = json.loads(document.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise HomeCorpusError(f"corpus contract is invalid JSON: {exc}") from exc
        return cls.from_dict(_object(value, "home corpus"))


@dataclass(frozen=True)
class HomeCorpusReport:
    corpus_id: str
    corpus_sha256: str
    commit: str
    tree_sha256: str
    dependency_lockset_sha256: str
    package_versions: Mapping[str, str]
    ui_bindings: tuple[str, ...]
    ui_commands: tuple[str, ...]
    build_contract: Mapping[str, Any]
    gates: Mapping[str, bool]

    @property
    def success(self) -> bool:
        return bool(self.gates) and all(self.gates.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": HOME_REPORT_SCHEMA,
            "corpus_id": self.corpus_id,
            "corpus_sha256": self.corpus_sha256,
            "commit": self.commit,
            "tree_sha256": self.tree_sha256,
            "dependency_lockset_sha256": self.dependency_lockset_sha256,
            "package_versions": dict(sorted(self.package_versions.items())),
            "ui": {
                "bindings": list(self.ui_bindings),
                "commands": list(self.ui_commands),
            },
            "build_contract": dict(self.build_contract),
            "gates": dict(sorted(self.gates.items())),
            "success": self.success,
        }


class _GitTree:
    def __init__(self, repository: str | Path, commit: str, subdirectory: str) -> None:
        self.repository = Path(repository).expanduser().absolute()
        if self.repository.is_symlink() or not (self.repository / ".git").exists():
            raise HomeCorpusError("checkout must be a regular Git worktree")
        self.commit = commit
        self.subdirectory = PurePosixPath(subdirectory)
        self._git("cat-file", "-e", f"{commit}^{{commit}}")
        listed = self._git(
            "ls-tree", "-r", "--name-only", commit, "--", self.subdirectory.as_posix()
        ).decode("utf-8", "strict")
        self.paths = tuple(line for line in listed.splitlines() if line)
        if not self.paths:
            raise HomeCorpusError("pinned commit does not contain the corpus subdirectory")

    def _git(self, *arguments: str) -> bytes:
        try:
            result = subprocess.run(
                ["git", "-C", str(self.repository), *arguments],
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise HomeCorpusError(f"cannot read pinned Git tree: {exc}") from exc
        return result.stdout

    def read(self, relative: str, *, max_bytes: int = 4 * 1024 * 1024) -> bytes:
        path = (self.subdirectory / require_logical_path(relative)).as_posix()
        if path not in self.paths:
            raise HomeCorpusError(f"required corpus path is absent at pinned commit: {relative}")
        data = self._git("show", f"{self.commit}:{path}")
        if len(data) > max_bytes:
            raise HomeCorpusError(f"corpus path exceeds size limit: {relative}")
        return data


def validate_home_corpus(
    contract: HomeCorpusContract,
    checkout: str | Path,
    *,
    lock_root: str | Path | None = None,
) -> HomeCorpusReport:
    tree = _GitTree(checkout, contract.commit, contract.subdirectory)
    locks_root = Path(lock_root).expanduser().absolute() if lock_root is not None else None
    if locks_root is None or locks_root.is_symlink() or not locks_root.is_dir():
        raise HomeCorpusError("lock_root must contain the pinned dependency lock bundle")
    lockset_hash = sha256()
    for lock in contract.dependency_locks:
        bundle = (locks_root / lock.bundle_path).absolute()
        if bundle.is_symlink() or not bundle.is_file() or locks_root not in bundle.parents:
            raise HomeCorpusError(f"dependency lock bundle is unavailable: {lock.bundle_path}")
        data = bundle.read_bytes()
        if len(data) > 4 * 1024 * 1024 or sha256(data).hexdigest() != lock.sha256:
            raise HomeCorpusError(f"dependency lock digest mismatch: {lock.bundle_path}")
        document = _json_object(data, f"dependency lock {lock.bundle_path}")
        if document.get("version") != 1 or not isinstance(document.get("dependencies"), Mapping):
            raise HomeCorpusError(f"unsupported NuGet lock contract: {lock.bundle_path}")
        lockset_hash.update(lock.target_path.encode("utf-8"))
        lockset_hash.update(b"\0")
        lockset_hash.update(bytes.fromhex(lock.sha256))
    required_paths = (
        contract.project_file,
        contract.metadata_file,
        contract.ui_file,
        contract.translations_file,
        *contract.driver_sources,
    )
    content = {path: tree.read(path) for path in required_paths}
    tree_hash = sha256()
    for path in sorted(content):
        tree_hash.update(path.encode("utf-8"))
        tree_hash.update(b"\0")
        tree_hash.update(sha256(content[path]).digest())

    project_root = _xml(content[contract.project_file], "project file")
    properties = {
        child.tag.rsplit("}", 1)[-1]: (child.text or "").strip()
        for group in project_root.findall("./PropertyGroup")
        for child in group
    }
    package_versions: dict[str, str] = {}
    windows_manifest = False
    for group in project_root.findall("./ItemGroup"):
        condition = group.attrib.get("Condition", "")
        for reference in group.findall("./PackageReference"):
            package_id = reference.attrib.get("Include", "")
            version = reference.attrib.get("Version", "")
            if not package_id or not version:
                raise HomeCorpusError("PackageReference requires Include and exact Version")
            if not _EXACT_VERSION.fullmatch(version) or any(ch in version for ch in "*[](),"):
                raise HomeCorpusError(f"PackageReference is not exact: {package_id}")
            package_versions[package_id] = version
            if package_id == "Crestron.DeviceDrivers.ManifestUtil":
                windows_manifest = "Windows_NT" in condition
    for package_id, expected in contract.required_packages.items():
        if package_versions.get(package_id) != expected:
            raise HomeCorpusError(
                f"required package mismatch for {package_id}: "
                f"expected {expected}, got {package_versions.get(package_id)!r}"
            )

    metadata = _json_object(content[contract.metadata_file], "driver metadata")
    api_root = _object(metadata.get("CrestronSerialDeviceApi"), "CrestronSerialDeviceApi")
    general = _object(api_root.get("GeneralInformation"), "GeneralInformation")
    extension = _object(general.get("ExtensionDeviceData"), "ExtensionDeviceData")
    guid = general.get("Guid")
    if not isinstance(guid, str) or not re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", guid
    ):
        raise HomeCorpusError("driver metadata Guid is invalid")
    if extension.get("IsExtensionDevice") is not True:
        raise HomeCorpusError("driver metadata must declare IsExtensionDevice=true")
    for key in ("Manufacturer", "BaseModel", "DriverVersion", "SdkVersion", "Description"):
        if not isinstance(general.get(key), str) or not general[key].strip():
            raise HomeCorpusError(f"driver metadata {key} is required")

    ui_text = _decode_text(content[contract.ui_file], "UI definition")
    ui_root = _xml(content[contract.ui_file], "UI definition")
    if ui_root.tag.rsplit("}", 1)[-1] != "uidefinition":
        raise HomeCorpusError("UI root must be uidefinition")
    bindings = tuple(sorted(set(_BINDING.findall(ui_text))))
    commands = tuple(sorted(set(_COMMAND.findall(ui_text))))
    translation_refs = set(_TRANSLATION.findall(ui_text))
    translations = _json_object(content[contract.translations_file], "translations")
    missing_translations = translation_refs - set(translations)
    if missing_translations:
        raise HomeCorpusError(f"UI translations are missing: {sorted(missing_translations)}")
    if any(not isinstance(translations[key], str) or not translations[key] for key in translation_refs):
        raise HomeCorpusError("referenced UI translations must be non-empty strings")

    source_text = "\n".join(
        _decode_text(content[path], f"driver source {path}") for path in contract.driver_sources
    )
    absent_bindings = [binding for binding in bindings if f'"{binding}"' not in source_text]
    absent_commands = [command for command in commands if f'"{command}"' not in source_text]
    if absent_bindings:
        raise HomeCorpusError(f"UI bindings are not implemented by the driver: {absent_bindings}")
    if absent_commands:
        raise HomeCorpusError(f"UI commands are not implemented by the driver: {absent_commands}")

    gates = {
        "commit_tree_pinned": True,
        "deterministic_net472_project": (
            properties.get("TargetFramework") == "net472"
            and properties.get("Deterministic", "").casefold() == "true"
        ),
        "exact_sdk_versions": True,
        "complete_dependency_lockset": True,
        "extension_metadata": True,
        "ui_contract": bool(bindings and commands),
        "manifest_util_windows_only": windows_manifest,
    }
    if not all(gates.values()):
        failed = sorted(name for name, passed in gates.items() if not passed)
        raise HomeCorpusError(f"home corpus gates failed: {failed}")
    return HomeCorpusReport(
        corpus_id=contract.corpus_id,
        corpus_sha256=contract.sha256,
        commit=contract.commit,
        tree_sha256=tree_hash.hexdigest(),
        dependency_lockset_sha256=lockset_hash.hexdigest(),
        package_versions=package_versions,
        ui_bindings=bindings,
        ui_commands=commands,
        build_contract={
            "native_linux_dll": "separate-locked-service-not-executed",
            "home_pkg": "separate-locked-carriage-service-not-executed",
            "processor_load": "needs-authorized-cp4r-bench",
            "vendor_sdk_contract_references": True,
            "vendor_postbuild_packager": "disabled",
        },
        gates=gates,
    )


def _decode_text(value: bytes, label: str) -> str:
    try:
        return value.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HomeCorpusError(f"{label} must be UTF-8") from exc


def _xml(value: bytes, label: str) -> ET.Element:
    if len(value) > 4 * 1024 * 1024:
        raise HomeCorpusError(f"{label} exceeds XML size limit")
    text = _decode_text(value, label)
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise HomeCorpusError(f"{label} must not contain DTD/entity declarations")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise HomeCorpusError(f"{label} is invalid XML: {exc}") from exc


def _json_object(value: bytes, label: str) -> Mapping[str, Any]:
    try:
        decoded = json.loads(_decode_text(value, label), object_pairs_hook=_unique)
    except json.JSONDecodeError as exc:
        raise HomeCorpusError(f"{label} is invalid JSON: {exc}") from exc
    return _object(decoded, label)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise HomeCorpusError(f"duplicate JSON key: {key}")
        result[key] = value
    return result
