"""Compile with open Roslyn using the unsigned public stub or content-locked metadata references."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable, Mapping, Sequence
import unicodedata

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from simpl_compiler.confined_input import ConfinedInputLimitError, read_confined_regular_file
from simplwin_clz.program_info import validate_assembly_name


RESULT_SCHEMA_VERSION = "simplwin.simplsharp.open-compile/v1"
REFERENCE_RESULT_SCHEMA_VERSION = "simplwin.simplsharp.open-compile/v2"
REQUEST_SCHEMA_VERSION = "simplwin.simplsharp.open-request/v1"
REFERENCE_REQUEST_SCHEMA_VERSION = "simplwin.simplsharp.open-request/v2"
CONTRACT_PROFILE = "simplsharp-program-minimal/v1"

DOTNET_ENV = "SIMPLWIN_OPEN_DOTNET"
CSC_ENV = "SIMPLWIN_OPEN_CSC"
NET472_REFS_ENV = "SIMPLWIN_NET472_REFERENCE_DIR"

MAX_SOURCE_FILES = 32
MAX_SOURCE_BYTES = 512 * 1024
MAX_TOTAL_SOURCE_BYTES = 2 * 1024 * 1024
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
MAX_DEADLINE_SECONDS = 300
MAX_PROCESS_CONTRACT_CACHE_ENTRIES = 8
MAX_COMPILE_REFERENCES = 8
MAX_COMPILE_REFERENCE_BYTES = 32 * 1024 * 1024

_DIAGNOSTIC = re.compile(
    r"^(?:(?P<path>.*?)\((?P<line>\d+),(?P<column>\d+)"
    r"(?:,(?P<end_line>\d+),(?P<end_column>\d+))?\):\s*)?"
    r"(?P<severity>error|warning)\s+(?P<code>[A-Z]{2,8}\d{3,5}):\s*"
    r"(?P<message>.*)$",
    re.IGNORECASE,
)

NET472_REFERENCE_NAMES = (
    "mscorlib.dll",
    "System.dll",
    "System.Core.dll",
    "Microsoft.CSharp.dll",
)

# Hand-authored from public metadata. The internal marker exposes the namespace without adding a public type.
SIMPLSHARP_PRO_CONTRACT_SOURCE = """\
using System.Reflection;
[assembly: AssemblyVersion("1.5.3.17")]
[assembly: AssemblyFileVersion("1.5.3.17")]
namespace Crestron.SimplSharp
{
    internal sealed class __CleanRoomContractMarker { }
}
namespace Crestron.SimplSharpPro
{
    public class CrestronControlSystem
    {
        public CrestronControlSystem() { }
        public virtual void InitializeSystem() { }
    }
}
"""

_CONTRACT_CACHE: dict[str, bytes] = {}
_CONTRACT_CACHE_LOCK = threading.Lock()


class OpenCompileError(ValueError):
    def __init__(self, code: str, result_kind: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.result_kind = result_kind


@dataclass(frozen=True)
class OpenCompilerToolchain:
    dotnet_exe: Path
    csc_dll: Path
    reference_dir: Path
    reference_files: tuple[Path, ...]
    dotnet_source: str
    csc_source: str
    references_source: str


@dataclass(frozen=True)
class OpenCompileRequest:
    workspace: Path
    primary_source: str
    source_files: tuple[str, ...] = ()
    assembly_name: str | None = None
    output_directory: str = "out"
    deadline_seconds: int = 60
    scratch_root: Path | None = None
    dotnet_exe: Path | None = None
    csc_dll: Path | None = None
    reference_assemblies_dir: Path | None = None
    compile_references: Mapping[str, bytes] | None = None


@dataclass(frozen=True)
class InvocationResult:
    exit_code: int
    stdout: str
    stderr: str


Driver = Callable[..., InvocationResult]


def _version_key(path: Path) -> tuple[tuple[int, object], ...]:
    parts: list[tuple[int, object]] = []
    for item in re.split(r"([0-9]+)", path.name):
        if item.isdigit():
            parts.append((1, int(item)))
        elif item:
            parts.append((0, item.casefold()))
    return tuple(parts)


def _regular_file(path: Path, label: str) -> Path:
    try:
        resolved = path.expanduser().resolve(strict=True)
    except OSError as exc:
        raise OpenCompileError(
            "SWOC201", "dependency_failure", f"{label} is unavailable"
        ) from exc
    if not resolved.is_file():
        raise OpenCompileError(
            "SWOC201", "dependency_failure", f"{label} is not a regular file"
        )
    return resolved


def _configured_path(
    explicit: Path | None,
    environment: Mapping[str, str],
    variable: str,
) -> tuple[Path | None, str | None]:
    if explicit is not None:
        return explicit, "explicit"
    value = environment.get(variable)
    if value:
        return Path(value), f"environment:{variable}"
    return None, None


def _discover_dotnet(
    explicit: Path | None, environment: Mapping[str, str]
) -> tuple[Path, str]:
    configured, source = _configured_path(explicit, environment, DOTNET_ENV)
    if configured is not None:
        return _regular_file(configured, "dotnet host"), str(source)
    found = shutil.which("dotnet", path=environment.get("PATH"))
    if found:
        return _regular_file(Path(found), "dotnet host"), "PATH"
    candidates = (
        Path.home() / ".dotnet" / "dotnet",
        Path("/usr/share/dotnet/dotnet"),
        Path("/usr/local/share/dotnet/dotnet"),
    )
    for candidate in candidates:
        if candidate.is_file():
            return _regular_file(candidate, "dotnet host"), "local-dotnet"
    raise OpenCompileError(
        "SWOC201",
        "dependency_failure",
        f"open dotnet host was not found (configure {DOTNET_ENV})",
    )


def _discover_csc(
    explicit: Path | None,
    environment: Mapping[str, str],
    dotnet: Path,
) -> tuple[Path, str]:
    configured, source = _configured_path(explicit, environment, CSC_ENV)
    if configured is not None:
        return _regular_file(configured, "Roslyn csc.dll"), str(source)
    sdk_root = dotnet.parent / "sdk"
    candidates = sorted(
        sdk_root.glob("*/Roslyn/bincore/csc.dll"),
        key=lambda item: _version_key(item.parents[2]),
        reverse=True,
    )
    for candidate in candidates:
        if candidate.is_file():
            return _regular_file(candidate, "Roslyn csc.dll"), "local-dotnet-sdk"
    raise OpenCompileError(
        "SWOC202",
        "dependency_failure",
        f"open Roslyn csc.dll was not found (configure {CSC_ENV})",
    )


def _reference_roots(environment: Mapping[str, str]) -> tuple[Path, ...]:
    roots: list[Path] = []
    packages = environment.get("NUGET_PACKAGES")
    if packages:
        roots.append(Path(packages))
    roots.append(Path.home() / ".nuget" / "packages")
    return tuple(dict.fromkeys(roots))


def _discover_references(
    explicit: Path | None, environment: Mapping[str, str]
) -> tuple[Path, tuple[Path, ...], str]:
    configured, source = _configured_path(explicit, environment, NET472_REFS_ENV)
    candidates: list[tuple[Path, str]] = []
    if configured is not None:
        candidates.append((configured, str(source)))
    else:
        for root in _reference_roots(environment):
            package = root / "microsoft.netframework.referenceassemblies.net472"
            versions = sorted(package.glob("*"), key=_version_key, reverse=True)
            candidates.extend(
                (
                    version / "build" / ".NETFramework" / "v4.7.2",
                    "cached-microsoft-net472",
                )
                for version in versions
            )
    for directory, candidate_source in candidates:
        try:
            resolved = directory.expanduser().resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_dir():
            continue
        files: list[Path] = []
        try:
            for name in NET472_REFERENCE_NAMES:
                files.append(_regular_file(resolved / name, f"net472 reference {name}"))
        except OpenCompileError:
            continue
        return resolved, tuple(files), candidate_source
    raise OpenCompileError(
        "SWOC203",
        "dependency_failure",
        "cached Microsoft net472 reference assemblies were not found "
        f"(configure {NET472_REFS_ENV}); no restore was attempted",
    )


def discover_open_toolchain(
    *,
    dotnet_exe: Path | None = None,
    csc_dll: Path | None = None,
    reference_assemblies_dir: Path | None = None,
    environment: Mapping[str, str] | None = None,
) -> OpenCompilerToolchain:
    env = os.environ if environment is None else environment
    dotnet, dotnet_source = _discover_dotnet(dotnet_exe, env)
    csc, csc_source = _discover_csc(csc_dll, env, dotnet)
    refs, reference_files, references_source = _discover_references(
        reference_assemblies_dir, env
    )
    return OpenCompilerToolchain(
        dotnet_exe=dotnet,
        csc_dll=csc,
        reference_dir=refs,
        reference_files=reference_files,
        dotnet_source=dotnet_source,
        csc_source=csc_source,
        references_source=references_source,
    )


def open_toolchain_identity(toolchain: OpenCompilerToolchain) -> dict[str, object]:
    dotnet_sha256 = _hash_file(toolchain.dotnet_exe)
    csc_sha256 = _hash_file(toolchain.csc_dll)
    reference_fingerprint = _reference_fingerprint(toolchain.reference_files)
    return {
        "kind": "open-roslyn-direct-csc",
        "target_framework_contract": "net472",
        "contract_profile": CONTRACT_PROFILE,
        "contract_fingerprint": _contract_cache_key(
            dotnet_sha256=dotnet_sha256,
            csc_sha256=csc_sha256,
            reference_fingerprint=reference_fingerprint,
        ),
        "dotnet_sha256": dotnet_sha256,
        "csc_sha256": csc_sha256,
        "reference_fingerprint": reference_fingerprint,
        "reference_names": [path.name for path in toolchain.reference_files],
    }


def _relative_path(value: str, label: str, *, suffix: str | None = None) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 512:
        raise OpenCompileError(
            "SWOC101", "invalid_input", f"{label} must be a bounded relative path"
        )
    if "\\" in value or "\0" in value or ":" in value:
        raise OpenCompileError(
            "SWOC101", "invalid_input", f"{label} contains a forbidden path character"
        )
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise OpenCompileError(
            "SWOC101", "invalid_input", f"{label} must not escape the workspace"
        )
    if suffix is not None and path.suffix.casefold() != suffix.casefold():
        raise OpenCompileError(
            "SWOC102", "invalid_input", f"{label} must end in {suffix}"
        )
    return path.as_posix()


def _collision_key(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def _compile_reference_inputs(
    values: Mapping[str, bytes] | None,
) -> tuple[tuple[str, bytes], ...]:
    if values is None:
        return ()
    if not isinstance(values, Mapping) or not 1 <= len(values) <= MAX_COMPILE_REFERENCES:
        raise OpenCompileError(
            "SWOC110", "invalid_input", "compile_references must be bounded and non-empty"
        )
    result: list[tuple[str, bytes]] = []
    collision_keys: set[str] = set()
    for raw_name, payload in values.items():
        name = _relative_path(raw_name, "compile reference")
        if len(PurePosixPath(name).parts) != 1:
            raise OpenCompileError(
                "SWOC110", "invalid_input", "compile reference names must be flat"
            )
        key = _collision_key(name)
        if key in collision_keys:
            raise OpenCompileError(
                "SWOC110", "invalid_input", "compile reference names collide"
            )
        if (
            not isinstance(payload, bytes)
            or not 2 <= len(payload) <= MAX_COMPILE_REFERENCE_BYTES
            or not payload.startswith(b"MZ")
        ):
            raise OpenCompileError(
                "SWOC110", "invalid_input", "compile reference is not a bounded PE image"
            )
        collision_keys.add(key)
        result.append((name, payload))
    return tuple(sorted(result, key=lambda item: item[0]))


def _reject_symlink_chain(root: Path, relative: str, *, include_leaf: bool) -> Path:
    current = root
    parts = PurePosixPath(relative).parts
    stop = len(parts) if include_leaf else max(0, len(parts) - 1)
    for part in parts[:stop]:
        current = current / part
        if current.is_symlink() or current.is_junction():
            raise OpenCompileError(
                "SWOC104", "invalid_input", "workspace paths must not traverse symlinks"
            )
        if current.exists() and not current.is_dir() and current != root / relative:
            raise OpenCompileError(
                "SWOC105", "invalid_input", "a workspace path parent is not a directory"
            )
    return root.joinpath(*parts)


def _load_sources(
    workspace: Path, primary: str, additional: Sequence[str]
) -> tuple[tuple[str, bytes], ...]:
    values = (primary, *additional)
    if len(values) > MAX_SOURCE_FILES:
        raise OpenCompileError(
            "SWOC103",
            "invalid_input",
            f"at most {MAX_SOURCE_FILES} sources are allowed",
        )
    normalized = tuple(_relative_path(item, "source", suffix=".cs") for item in values)
    keys = [_collision_key(item) for item in normalized]
    if len(keys) != len(set(keys)):
        raise OpenCompileError(
            "SWOC103", "invalid_input", "source paths collide by case or Unicode"
        )
    loaded: list[tuple[str, bytes]] = []
    total = 0
    for relative in normalized:
        source = _reject_symlink_chain(workspace, relative, include_leaf=True)
        if source.is_symlink() or not source.is_file():
            raise OpenCompileError(
                "SWOC104", "invalid_input", f"source is not a regular file: {relative}"
            )
        try:
            item = read_confined_regular_file(workspace, relative, maximum=MAX_SOURCE_BYTES)
            if item is None:
                raise OpenCompileError(
                    "SWOC106", "invalid_input", f"source is unsafe, unreadable or changed: {relative}"
                )
            payload = item.payload
            payload.decode("utf-8")
        except ConfinedInputLimitError as exc:
            raise OpenCompileError(
                "SWOC106", "invalid_input", f"source exceeds limit: {relative}"
            ) from exc
        except UnicodeDecodeError as exc:
            raise OpenCompileError(
                "SWOC106", "invalid_input", f"source is not UTF-8: {relative}"
            ) from exc
        except OSError as exc:
            raise OpenCompileError(
                "SWOC106", "invalid_input", f"source cannot be read: {relative}"
            ) from exc
        if b"\0" in payload:
            raise OpenCompileError(
                "SWOC106", "invalid_input", f"source contains NUL: {relative}"
            )
        total += len(payload)
        if total > MAX_TOTAL_SOURCE_BYTES:
            raise OpenCompileError(
                "SWOC106", "invalid_input", "total source bytes exceed limit"
            )
        loaded.append((relative, payload))
    return tuple(loaded)


def _prepare_output_parent(workspace: Path, relative: str) -> Path:
    parent = _reject_symlink_chain(workspace, relative, include_leaf=True)
    current = workspace
    for part in PurePosixPath(relative).parts:
        current = current / part
        if current.exists():
            if current.is_symlink() or current.is_junction() or not current.is_dir():
                raise OpenCompileError(
                    "SWOC104",
                    "invalid_input",
                    "output directory is not a regular directory",
                )
        else:
            current.mkdir()
    if parent.resolve(strict=True) != current.resolve(strict=True):
        raise OpenCompileError(
            "SWOC104", "invalid_input", "output directory escaped the workspace"
        )
    return parent


def _preflight_output_parent(workspace: Path, relative: str) -> None:
    current = workspace
    for part in PurePosixPath(relative).parts:
        current = current / part
        if current.is_symlink() or current.is_junction():
            raise OpenCompileError(
                "SWOC104", "invalid_input", "output directory must not be a symlink"
            )
        if current.exists() and not current.is_dir():
            raise OpenCompileError(
                "SWOC105", "invalid_input", "output directory parent is not a directory"
            )
        if not current.exists():
            break


def _safe_workspace(path: Path) -> Path:
    if path.is_symlink() or path.is_junction():
        raise OpenCompileError(
            "SWOC104", "invalid_input", "workspace must not be a symlink"
        )
    try:
        workspace = path.resolve(strict=True)
    except OSError as exc:
        raise OpenCompileError(
            "SWOC100", "invalid_input", "workspace is unavailable"
        ) from exc
    if not workspace.is_dir():
        raise OpenCompileError(
            "SWOC100", "invalid_input", "workspace must be a directory"
        )
    return workspace


def _new_scratch(scratch_root: Path | None) -> Path:
    if scratch_root is None:
        return Path(tempfile.mkdtemp(prefix="simplwin-open-compiler-"))
    scratch_root = scratch_root.expanduser()
    if scratch_root.is_symlink() or scratch_root.is_junction():
        raise OpenCompileError(
            "SWOC104", "invalid_input", "scratch_root must not be a symlink"
        )
    scratch_root.mkdir(parents=True, exist_ok=True)
    if not scratch_root.is_dir():
        raise OpenCompileError(
            "SWOC105", "invalid_input", "scratch_root is not a directory"
        )
    return Path(tempfile.mkdtemp(prefix="compile-", dir=scratch_root))


def _subprocess_driver(
    *,
    argv: Sequence[str],
    cwd: Path,
    timeout_seconds: float,
    environment: Mapping[str, str],
) -> InvocationResult:
    completed = subprocess.run(
        list(argv),
        cwd=str(cwd),
        env=dict(environment),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        shell=False,
        check=False,
    )
    return InvocationResult(completed.returncode, completed.stdout, completed.stderr)


def _compiler_environment(toolchain: OpenCompilerToolchain) -> dict[str, str]:
    return {
        "DOTNET_ROOT": str(toolchain.dotnet_exe.parent),
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1",
        "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        "DOTNET_MULTILEVEL_LOOKUP": "0",
        "DOTNET_CLI_UI_LANGUAGE": "en-US",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": str(toolchain.dotnet_exe.parent),
    }


def _base_csc_argv(toolchain: OpenCompilerToolchain, scratch: Path) -> list[str]:
    return [
        str(toolchain.dotnet_exe),
        str(toolchain.csc_dll),
        "/noconfig",
        "/nostdlib+",
        "/target:library",
        "/platform:anycpu",
        "/deterministic+",
        "/optimize+",
        "/langversion:latest",
        "/utf8output",
        "/warn:4",
        "/unsafe-",
        "/checked+",
        "/errorendlocation",
        f"/pathmap:{scratch}=/_/",
        *(f"/reference:{path}" for path in toolchain.reference_files),
    ]


def _parse_diagnostics(
    output: str, redactions: Mapping[str, str]
) -> list[dict[str, object]]:
    scrubbed = output
    for raw, replacement in sorted(redactions.items(), key=lambda item: -len(item[0])):
        if raw:
            scrubbed = scrubbed.replace(raw, replacement)
    rows: list[dict[str, object]] = []
    for line in scrubbed.splitlines():
        match = _DIAGNOSTIC.match(line.strip())
        if not match:
            continue
        row: dict[str, object] = {
            "code": match.group("code").upper(),
            "severity": match.group("severity").lower(),
            "message": match.group("message")[:1000],
        }
        if match.group("path"):
            row["path"] = match.group("path")
            row["line"] = int(match.group("line"))
            row["column"] = int(match.group("column"))
            if match.group("end_line"):
                row["end_line"] = int(match.group("end_line"))
                row["end_column"] = int(match.group("end_column"))
        rows.append(row)
    return rows[:100]


def _hash_file(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _reference_fingerprint(files: Sequence[Path]) -> str:
    digest = sha256()
    for path in files:
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(_hash_file(path).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def _contract_cache_key(
    *, dotnet_sha256: str, csc_sha256: str, reference_fingerprint: str
) -> str:
    digest = sha256()
    for value in (
        CONTRACT_PROFILE,
        sha256(SIMPLSHARP_PRO_CONTRACT_SOURCE.encode("utf-8")).hexdigest(),
        dotnet_sha256,
        csc_sha256,
        reference_fingerprint,
    ):
        digest.update(value.encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def _cached_contract(key: str) -> bytes | None:
    with _CONTRACT_CACHE_LOCK:
        return _CONTRACT_CACHE.get(key)


def _store_contract(key: str, payload: bytes) -> None:
    with _CONTRACT_CACHE_LOCK:
        if key not in _CONTRACT_CACHE and (
            len(_CONTRACT_CACHE) >= MAX_PROCESS_CONTRACT_CACHE_ENTRIES
        ):
            oldest = next(iter(_CONTRACT_CACHE))
            del _CONTRACT_CACHE[oldest]
        _CONTRACT_CACHE[key] = payload


def _rva_offset(payload: bytes, pe: int, rva: int) -> int:
    section_count = struct.unpack_from("<H", payload, pe + 6)[0]
    optional_size = struct.unpack_from("<H", payload, pe + 20)[0]
    section = pe + 24 + optional_size
    for index in range(section_count):
        offset = section + index * 40
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", payload, offset + 8
        )
        span = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + span:
            return raw_pointer + (rva - virtual_address)
    raise ValueError("RVA is outside every PE section")


def _validate_managed_dll(path: Path) -> dict[str, object]:
    size = path.stat().st_size
    if size <= 0 or size > MAX_ARTIFACT_BYTES:
        raise ValueError("assembly is empty or exceeds the size limit")
    payload = path.read_bytes()
    if len(payload) < 256 or payload[:2] != b"MZ":
        raise ValueError("assembly is not a PE image")
    pe = struct.unpack_from("<I", payload, 0x3C)[0]
    if pe + 24 > len(payload) or payload[pe : pe + 4] != b"PE\0\0":
        raise ValueError("assembly has no PE header")
    machine = struct.unpack_from("<H", payload, pe + 4)[0]
    characteristics = struct.unpack_from("<H", payload, pe + 22)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", payload, optional)[0]
    if magic != 0x10B:
        raise ValueError("assembly is not PE32")
    cli_rva = struct.unpack_from("<I", payload, optional + 96 + (14 * 8))[0]
    if not cli_rva:
        raise ValueError("assembly has no CLI header")
    cli = _rva_offset(payload, pe, cli_rva)
    cor_flags = struct.unpack_from("<I", payload, cli + 16)[0]
    entry_point = struct.unpack_from("<I", payload, cli + 20)[0]
    if machine != 0x14C or not (characteristics & 0x2000) or not (cor_flags & 0x1):
        raise ValueError("assembly does not satisfy I386/DLL/ILOnly")
    return {
        "machine": "I386",
        "pe": "PE32",
        "dll": True,
        "il_only": True,
        "has_entry_point": entry_point != 0,
    }


def _artifact(path: Path, relative: str) -> dict[str, object]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("compiler artifact is absent or non-regular")
    size = path.stat().st_size
    if size <= 0 or size > MAX_ARTIFACT_BYTES:
        raise ValueError("compiler artifact is empty or exceeds the size limit")
    return {"relative_path": relative, "bytes": size, "sha256": _hash_file(path)}


def _failure(
    *,
    result_kind: str,
    diagnostics: Sequence[Mapping[str, object]],
    duration_ms: int,
    reason: str,
    inputs: Sequence[Mapping[str, object]] = (),
    request_sha256: str | None = None,
    toolchain: Mapping[str, object] | None = None,
    driver: Mapping[str, object] | None = None,
    reference_bound: bool = False,
    compile_references: Sequence[Mapping[str, object]] = (),
) -> dict[str, object]:
    rows = [dict(item) for item in diagnostics]
    policy = {
        "direct_csc": True,
        "shell": False,
        "caller_project_evaluated": False,
        "package_restore": False,
        "analyzers": False,
        "source_generators": False,
        "vendor_binaries": False,
    }
    if reference_bound:
        policy["vendor_binaries"] = True
        policy["proprietary_compile_references"] = True
    result = {
        "schema_version": (
            REFERENCE_RESULT_SCHEMA_VERSION if reference_bound else RESULT_SCHEMA_VERSION
        ),
        "capability": "module.compile.simplsharp.open",
        "provider": (
            "content-bound-open-roslyn"
            if reference_bound
            else "cleanroom-open-roslyn"
        ),
        "success": False,
        "result_kind": result_kind,
        "reason": reason,
        "inputs": [dict(item) for item in inputs],
        "request_sha256": request_sha256,
        "diagnostics": rows,
        "diagnostic_codes": list(dict.fromkeys(str(row["code"]) for row in rows)),
        "artifacts": [],
        "duration_ms": duration_ms,
        "toolchain": dict(toolchain or {}),
        "driver": dict(driver or {}),
        "policy": policy,
        "executed_proprietary_binaries": [],
        "runtime_identity": {"status": "unbound"},
        "packaging": "not_performed",
        "processor_acceptance": "unproven",
    }
    if reference_bound:
        result["runtime_identity"] = {
            "status": "content-bound",
            "compile_references": [dict(item) for item in compile_references],
        }
    return result


def compile_open_assembly(
    request: OpenCompileRequest,
    *,
    driver: Driver | None = None,
    environment: Mapping[str, str] | None = None,
) -> dict[str, object]:
    started = time.monotonic()
    scratch: Path | None = None
    toolchain_report: dict[str, object] = {}
    input_report: list[dict[str, object]] = []
    reference_report: list[dict[str, object]] = []
    reference_bound = request.compile_references is not None
    request_sha256: str | None = None
    try:
        if (
            not isinstance(request.deadline_seconds, int)
            or isinstance(request.deadline_seconds, bool)
            or not 1 <= request.deadline_seconds <= MAX_DEADLINE_SECONDS
        ):
            raise OpenCompileError(
                "SWOC107",
                "invalid_input",
                f"deadline_seconds must be 1..{MAX_DEADLINE_SECONDS}",
            )
        workspace = _safe_workspace(request.workspace)
        sources = _load_sources(workspace, request.primary_source, request.source_files)
        compile_references = _compile_reference_inputs(request.compile_references)
        input_report = [
            {
                "relative_path": relative,
                "bytes": len(payload),
                "sha256": sha256(payload).hexdigest(),
            }
            for relative, payload in sources
        ]
        reference_report = [
            {
                "filename": name,
                "bytes": len(payload),
                "sha256": sha256(payload).hexdigest(),
            }
            for name, payload in compile_references
        ]
        assembly_name = (
            request.assembly_name or PurePosixPath(request.primary_source).stem
        )
        try:
            assembly_name = validate_assembly_name(assembly_name)
        except ValueError as exc:
            raise OpenCompileError(
                "SWOC108",
                "invalid_input",
                str(exc),
            ) from exc
        output_directory = _relative_path(request.output_directory, "output_directory")
        request_document = {
            "schema_version": (
                REFERENCE_REQUEST_SCHEMA_VERSION
                if reference_bound
                else REQUEST_SCHEMA_VERSION
            ),
            "primary_source": request.primary_source,
            "inputs": input_report,
            "assembly_name": assembly_name,
            "output_directory": output_directory,
        }
        if reference_bound:
            request_document["compile_references"] = reference_report
        request_sha256 = sha256(
            json.dumps(
                request_document,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        _preflight_output_parent(workspace, output_directory)
        dll_relative = f"{output_directory}/{assembly_name}.dll"
        pdb_relative = f"{output_directory}/{assembly_name}.pdb"
        dll_destination = workspace.joinpath(*PurePosixPath(dll_relative).parts)
        pdb_destination = workspace.joinpath(*PurePosixPath(pdb_relative).parts)
        if any(
            path.exists() or path.is_symlink()
            for path in (dll_destination, pdb_destination)
        ):
            raise OpenCompileError(
                "SWOC109",
                "invalid_input",
                "output already exists; overwrite is refused",
            )
        source_keys = {_collision_key(relative) for relative, _payload in sources}
        if (
            _collision_key(dll_relative) in source_keys
            or _collision_key(pdb_relative) in source_keys
        ):
            raise OpenCompileError(
                "SWOC109", "invalid_input", "output collides with a source path"
            )

        toolchain = discover_open_toolchain(
            dotnet_exe=request.dotnet_exe,
            csc_dll=request.csc_dll,
            reference_assemblies_dir=request.reference_assemblies_dir,
            environment=environment,
        )
        toolchain_identity = open_toolchain_identity(toolchain)
        contract_fingerprint = str(toolchain_identity["contract_fingerprint"])
        toolchain_report = {
            **toolchain_identity,
            "discovery": {
                "dotnet": toolchain.dotnet_source,
                "csc": toolchain.csc_source,
                "references": toolchain.references_source,
            },
            "caller_project_evaluated": False,
            "package_restore": False,
        }
        if reference_bound:
            toolchain_report["proprietary_compile_references_loaded"] = True
            toolchain_report["vendor_executables_loaded"] = False
        else:
            toolchain_report["vendor_binaries_loaded"] = False

        # Roslyn applies /pathmap to the resolved directory: a Windows short name or the macOS /private alias.
        scratch = _new_scratch(request.scratch_root).resolve()
        (scratch / "src").mkdir()
        (scratch / "contract").mkdir()
        (scratch / "artifacts").mkdir()
        for relative, payload in sources:
            destination = scratch / "src" / Path(*PurePosixPath(relative).parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)
        if reference_bound:
            for name, payload in compile_references:
                (scratch / "contract" / name).write_bytes(payload)
        else:
            contract_source = scratch / "contract" / "SimplSharpPro.cs"
            contract_source.write_text(
                SIMPLSHARP_PRO_CONTRACT_SOURCE, encoding="utf-8", newline="\n"
            )

        invoke = driver or _subprocess_driver
        deadline = started + request.deadline_seconds

        def run(argv: Sequence[str]) -> InvocationResult:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(
                    list(argv[:2]), request.deadline_seconds
                )
            return invoke(
                argv=tuple(argv),
                cwd=scratch,
                timeout_seconds=remaining,
                environment=_compiler_environment(toolchain),
            )

        base = _base_csc_argv(toolchain, scratch)
        redactions = {
            str(scratch): "scratch://",
            str(workspace): "workspace://",
            str(toolchain.dotnet_exe.parent): "toolchain://dotnet",
            str(toolchain.reference_dir): "toolchain://net472",
        }
        contract_started = time.monotonic()
        if reference_bound:
            contract_cache = "not_applicable"
            reference_arguments = [
                f"/reference:contract/{name}" for name, _payload in compile_references
            ]
        else:
            contract_dll = scratch / "contract" / "SimplSharpPro.dll"
            contract_key = contract_fingerprint
            contract_payload = _cached_contract(contract_key)
            contract_cache = "hit" if contract_payload is not None else "miss"
            if contract_payload is None:
                contract_result = run(
                    [
                        *base,
                        "/debug-",
                        "/out:contract/SimplSharpPro.dll",
                        "contract/SimplSharpPro.cs",
                    ]
                )
                contract_text = contract_result.stdout + "\n" + contract_result.stderr
                contract_diagnostics = _parse_diagnostics(contract_text, redactions)
                if contract_result.exit_code != 0:
                    if not contract_diagnostics:
                        contract_diagnostics = [
                            {
                                "code": "SWOC204",
                                "severity": "error",
                                "message": "clean-room contract stub compilation failed",
                            }
                        ]
                    return _failure(
                        result_kind="dependency_failure",
                        diagnostics=contract_diagnostics,
                        duration_ms=round((time.monotonic() - started) * 1000),
                        reason="clean-room contract stub compilation failed",
                        inputs=input_report,
                        request_sha256=request_sha256,
                        toolchain=toolchain_report,
                        driver={
                            "stage": "contract",
                            "exit_code": contract_result.exit_code,
                            "contract_cache": contract_cache,
                        },
                    )
            else:
                contract_dll.write_bytes(contract_payload)
            _validate_managed_dll(contract_dll)
            if contract_cache == "miss":
                contract_payload = contract_dll.read_bytes()
                _store_contract(contract_key, contract_payload)
            reference_arguments = ["/reference:contract/SimplSharpPro.dll"]
        contract_ms = round((time.monotonic() - contract_started) * 1000)

        source_arguments = [f"src/{relative}" for relative, _payload in sources]
        source_started = time.monotonic()
        compile_result = run(
            [
                *base,
                "/debug:portable",
                f"/out:artifacts/{assembly_name}.dll",
                f"/pdb:artifacts/{assembly_name}.pdb",
                *reference_arguments,
                *source_arguments,
            ]
        )
        source_ms = round((time.monotonic() - source_started) * 1000)
        compiler_text = compile_result.stdout + "\n" + compile_result.stderr
        diagnostics = _parse_diagnostics(compiler_text, redactions)
        driver_report = {
            "stage": "source",
            "exit_code": compile_result.exit_code,
            "argv_policy": "fixed-direct-csc-no-shell",
            "source_count": len(sources),
            "contract_cache": contract_cache,
            "phase_ms": {"contract": contract_ms, "source": source_ms},
        }
        if compile_result.exit_code != 0:
            if not diagnostics:
                diagnostics = [
                    {
                        "code": "SWOC300",
                        "severity": "error",
                        "message": "Roslyn rejected the source without a parsed diagnostic",
                    }
                ]
            return _failure(
                result_kind="compile_failure",
                diagnostics=diagnostics,
                duration_ms=round((time.monotonic() - started) * 1000),
                reason="open Roslyn rejected the source",
                inputs=input_report,
                request_sha256=request_sha256,
                toolchain=toolchain_report,
                driver=driver_report,
                reference_bound=reference_bound,
                compile_references=reference_report,
            )

        dll_scratch = scratch / "artifacts" / f"{assembly_name}.dll"
        pdb_scratch = scratch / "artifacts" / f"{assembly_name}.pdb"
        pe_contract = _validate_managed_dll(dll_scratch)
        if (
            not pdb_scratch.is_file()
            or not 0 < pdb_scratch.stat().st_size <= MAX_ARTIFACT_BYTES
        ):
            raise OpenCompileError(
                "SWOC302", "artifact_failure", "compiler did not emit a bounded PDB"
            )
        with pdb_scratch.open("rb") as pdb_stream:
            pdb_magic = pdb_stream.read(4)
        if pdb_magic != b"BSJB":
            raise OpenCompileError(
                "SWOC302", "artifact_failure", "compiler did not emit a portable PDB"
            )
        dll_artifact = _artifact(dll_scratch, dll_relative)
        pdb_artifact = _artifact(pdb_scratch, pdb_relative)

        _prepare_output_parent(workspace, output_directory)
        published: list[Path] = []
        try:
            for source, destination in (
                (dll_scratch, dll_destination),
                (pdb_scratch, pdb_destination),
            ):
                if destination.exists() or destination.is_symlink():
                    raise FileExistsError("output appeared during compilation")
                with (
                    source.open("rb") as input_stream,
                    destination.open("xb") as output_stream,
                ):
                    shutil.copyfileobj(input_stream, output_stream, 1024 * 1024)
                published.append(destination)
        except Exception:
            for path in published:
                if path.is_file() and not path.is_symlink():
                    path.unlink()
            raise OpenCompileError(
                "SWOC303", "publish_failure", "artifact publication failed closed"
            )

        result = {
            "schema_version": (
                REFERENCE_RESULT_SCHEMA_VERSION
                if reference_bound
                else RESULT_SCHEMA_VERSION
            ),
            "capability": "module.compile.simplsharp.open",
            "provider": (
                "content-bound-open-roslyn"
                if reference_bound
                else "cleanroom-open-roslyn"
            ),
            "success": True,
            "result_kind": "assembly_only",
            "reason": "",
            "inputs": input_report,
            "request_sha256": request_sha256,
            "artifacts": [dll_artifact, pdb_artifact],
            "diagnostics": diagnostics,
            "diagnostic_codes": list(
                dict.fromkeys(str(row["code"]) for row in diagnostics)
            ),
            "assembly_contract": pe_contract,
            "toolchain": toolchain_report,
            "driver": driver_report,
            "policy": {
                "direct_csc": True,
                "shell": False,
                "caller_project_evaluated": False,
                "package_restore": False,
                "analyzers": False,
                "source_generators": False,
                "vendor_binaries": False,
            },
            "executed_proprietary_binaries": [],
            "runtime_identity": {
                "status": "unbound",
                "compile_reference": {
                    "name": "SimplSharpPro",
                    "version": "1.5.3.17",
                    "public_key_token": None,
                    "kind": "unsigned-clean-room-contract-stub",
                },
                "observed_target_reference": {
                    "name": "SimplSharpPro",
                    "version": "1.5.3.17",
                    "public_key_token": "1099c178b3b54c3b",
                    "source": "authorized SDK output public AssemblyRef",
                },
                "reason": "the clean-room compile reference is intentionally unsigned",
            },
            "packaging": "not_performed",
            "processor_acceptance": "unproven",
            "duration_ms": round((time.monotonic() - started) * 1000),
        }
        if reference_bound:
            result["compile_references"] = reference_report
            result["policy"]["vendor_binaries"] = True
            result["policy"]["proprietary_compile_references"] = True
            result["runtime_identity"] = {
                "status": "content-bound",
                "compile_references": reference_report,
                "reason": "locked external references were consumed as metadata only",
            }
        else:
            result["contract_profile"] = CONTRACT_PROFILE
        return result
    except OpenCompileError as exc:
        return _failure(
            result_kind=exc.result_kind,
            diagnostics=[{"code": exc.code, "severity": "error", "message": str(exc)}],
            duration_ms=round((time.monotonic() - started) * 1000),
            reason=str(exc),
            inputs=input_report,
            request_sha256=request_sha256,
            toolchain=toolchain_report,
            reference_bound=reference_bound,
            compile_references=reference_report,
        )
    except subprocess.TimeoutExpired:
        return _failure(
            result_kind="timeout",
            diagnostics=[
                {
                    "code": "SWOC301",
                    "severity": "error",
                    "message": "open Roslyn exceeded the bounded deadline",
                }
            ],
            duration_ms=round((time.monotonic() - started) * 1000),
            reason="open Roslyn exceeded the bounded deadline",
            inputs=input_report,
            request_sha256=request_sha256,
            toolchain=toolchain_report,
            reference_bound=reference_bound,
            compile_references=reference_report,
        )
    except (OSError, ValueError, struct.error) as exc:
        return _failure(
            result_kind="artifact_failure",
            diagnostics=[
                {
                    "code": "SWOC399",
                    "severity": "error",
                    "message": (
                        f"{type(exc).__name__} at the bounded artifact boundary"
                    ),
                }
            ],
            duration_ms=round((time.monotonic() - started) * 1000),
            reason="open compiler failed at its bounded artifact boundary",
            inputs=input_report,
            request_sha256=request_sha256,
            toolchain=toolchain_report,
            reference_bound=reference_bound,
            compile_references=reference_report,
        )
    finally:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m simplwin_clz.open_compiler",
        description=(
            "Compile bounded SIMPL#-PROGRAM C# sources into deterministic net472 "
            "DLL/PDB artifacts with open Roslyn. This is an assembly-only clean-room "
            "step; it does not create a deployable CLZ/CPZ or claim processor acceptance."
        ),
    )
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--primary-source", required=True)
    parser.add_argument(
        "--source",
        action="append",
        default=[],
        help="additional workspace-relative UTF-8 .cs input (repeatable)",
    )
    parser.add_argument("--assembly-name")
    parser.add_argument("--output-directory", default="out")
    parser.add_argument("--deadline-seconds", type=int, default=60)
    parser.add_argument("--scratch-root", type=Path)
    parser.add_argument("--dotnet", type=Path, help=f"override {DOTNET_ENV}")
    parser.add_argument("--csc", type=Path, help=f"override {CSC_ENV}")
    parser.add_argument(
        "--net472-reference-directory",
        type=Path,
        help=f"override {NET472_REFS_ENV}; no package restore is performed",
    )
    parser.add_argument("--result", type=Path, help="write result JSON here")
    args = parser.parse_args(argv)

    result = compile_open_assembly(
        OpenCompileRequest(
            workspace=args.workspace,
            primary_source=args.primary_source,
            source_files=tuple(args.source),
            assembly_name=args.assembly_name,
            output_directory=args.output_directory,
            deadline_seconds=args.deadline_seconds,
            scratch_root=args.scratch_root,
            dotnet_exe=args.dotnet,
            csc_dll=args.csc,
            reference_assemblies_dir=args.net472_reference_directory,
        )
    )
    payload = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.result is None:
        sys.stdout.write(payload)
    else:
        args.result.parent.mkdir(parents=True, exist_ok=True)
        args.result.write_text(payload, encoding="utf-8", newline="\n")
    return 0 if result.get("success") else 2


if __name__ == "__main__":
    raise SystemExit(main())
