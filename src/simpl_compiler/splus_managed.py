"""Compile translated modules against caller-supplied runtime and library references in private scratch space."""

from __future__ import annotations

import subprocess
import tempfile
import threading
from collections.abc import Callable, Mapping, Sequence
from contextvars import ContextVar
from itertools import product
from pathlib import Path

from simplwin_clz.open_compiler import discover_open_toolchain

from .version_resource import VersionResourceError, pad_string_lengths

# The CLI metadata version vendor modules carry; the open compiler emits a later one in the same 12-byte field.
VENDOR_METADATA_VERSION = b"v2.0.50727"
OPEN_COMPILER_METADATA_VERSION = b"v4.0.30319"
COMPILE_SECONDS = 60
MAX_CHECKED_REFERENCES = 2


class ManagedCompileError(ValueError):
    def __init__(self, message: str, diagnostics: str = "") -> None:
        super().__init__(message)
        self.diagnostics = diagnostics


class ReferenceSelectionError(ManagedCompileError):
    """Two candidate references did not establish one compiled assembly."""


class ReferenceStage:
    """Reference files shared by the compiles of one build, each written once and keyed by its name and bytes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._files: dict[tuple[str, bytes], Path] = {}
        self._toolchain = None
        self._directory: tempfile.TemporaryDirectory | None = None

    def __enter__(self) -> "ReferenceStage":
        self._token = _ACTIVE_STAGE.set(self)
        return self

    def __exit__(self, *_exc) -> None:
        _ACTIVE_STAGE.reset(self._token)
        with self._lock:
            self._files.clear()
            if self._directory is not None:
                self._directory.cleanup()
                self._directory = None

    def toolchain(self):
        with self._lock:
            if self._toolchain is None:
                self._toolchain = discover_open_toolchain()
            return self._toolchain

    def path(self, name: str, data: bytes) -> Path:
        with self._lock:
            found = self._files.get((name, data))
            if found is None:
                if self._directory is None:
                    self._directory = tempfile.TemporaryDirectory(prefix="simplwin-references-")
                found = Path(self._directory.name) / name
                if found.exists():
                    # A second content under one filename keeps that filename in a folder of its own.
                    found = found.parent / str(len(self._files)) / name
                    found.parent.mkdir()
                found.write_bytes(data)
                self._files[(name, data)] = found
            return found


# A build's compiles find its stage through their context, so a substituted compiler keeps the plain signature.
_ACTIVE_STAGE: ContextVar[ReferenceStage | None] = ContextVar("simplwin_reference_stage", default=None)


def retarget_metadata_version(image: bytes) -> bytes:
    marker = image.find(b"BSJB")
    if marker < 0:
        raise ManagedCompileError("not a CLI image: no metadata root")
    length = int.from_bytes(image[marker + 12 : marker + 16], "little")
    start = marker + 16
    current = image[start : start + length].rstrip(b"\x00")
    if current == VENDOR_METADATA_VERSION:
        return image
    if current != OPEN_COMPILER_METADATA_VERSION:
        raise ManagedCompileError("unexpected CLI metadata version")
    return image[:start] + VENDOR_METADATA_VERSION.ljust(length, b"\x00") + image[start + length :]


def compile_assembly(
    csharp: str,
    assembly_name: str,
    references: Mapping[str, bytes],
    *,
    extra_references: Sequence[Path] = (),
    alternate_references: Sequence[tuple[str, bytes]] = (),
    reference_public_key: bytes | None = None,
    input_checks: list[bool] | None = None,
    refusal_check: Callable[[str, str, Sequence[Path]], bool] | None = None,
) -> bytes:
    """Prefer framework references on filename collisions and require alternate reference sets to reproduce the DLL."""

    # Alternates are swapped into a reference file in place, so they need a private copy.
    shared = _ACTIVE_STAGE.get() if not alternate_references else None
    toolchain = shared.toolchain() if shared is not None else discover_open_toolchain()
    with tempfile.TemporaryDirectory(prefix="simplwin-splus-") as raw:
        scratch = Path(raw)
        staged = scratch / "references"
        staged.mkdir()
        references_by_name = list(toolchain.reference_files)
        seen = {path.name.casefold() for path in references_by_name}
        for name, data in references.items():
            if Path(name).name != name or name.casefold() in seen:
                continue
            seen.add(name.casefold())
            if shared is not None:
                references_by_name.append(shared.path(name, data))
                continue
            (staged / name).write_bytes(data)
            references_by_name.append(staged / name)
        for path in extra_references:
            if path.name.casefold() not in seen:
                seen.add(path.name.casefold())
                references_by_name.append(path)
        source = scratch / f"{assembly_name}.cs"
        source.write_text(csharp, encoding="utf-8", newline="\n")
        target = scratch / f"{assembly_name}.dll"
        argv = [
            str(toolchain.dotnet_exe),
            str(toolchain.csc_dll),
            "/noconfig",
            "/nostdlib+",
            "/target:library",
            "/platform:anycpu",
            "/deterministic+",
            "/langversion:latest",
            "/utf8output",
            "/warn:4",
            "/unsafe-",
            f"/out:{target}",
            *(f"/reference:{path}" for path in references_by_name),
            str(source),
        ]
        environment = {
            "DOTNET_ROOT": str(toolchain.dotnet_exe.parent),
            "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
            "DOTNET_NOLOGO": "1",
            "DOTNET_MULTILEVEL_LOOKUP": "0",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": str(toolchain.dotnet_exe.parent),
        }
        if reference_public_key is not None:
            key = scratch / "public.snk"
            key.write_bytes(reference_public_key)
            argv.extend(("/refonly", "/publicsign+", f"/keyfile:{key}"))
        if input_checks is not None:
            argv.append(f"/touchedfiles:{scratch / 'inputs'}")

        def compile_once() -> bytes:
            if input_checks is not None:
                (scratch / "inputs.read").unlink(missing_ok=True)
            try:
                completed = subprocess.run(
                    argv, cwd=str(scratch), env=environment, capture_output=True, text=True, timeout=COMPILE_SECONDS, check=False
                )
            except subprocess.TimeoutExpired as error:
                raise ManagedCompileError("the managed compiler timed out") from error
            if input_checks is not None:
                allowed = {str(path).upper() for path in [source, *references_by_name]}
                try:
                    reads = set((scratch / "inputs.read").read_text(encoding="utf-8-sig").splitlines())
                except (OSError, UnicodeError):
                    reads = set()
                input_checks.append(str(source).upper() in reads and reads <= allowed)
            if completed.returncode != 0 or not target.is_file():
                if completed.returncode > 0 and input_checks is not None and not input_checks[-1] and refusal_check:
                    input_checks[-1] = refusal_check(csharp, assembly_name, references_by_name)
                raise ManagedCompileError("the managed compiler refused the translation", completed.stdout + completed.stderr)
            return target.read_bytes()

        if not alternate_references:
            compiled = compile_once()
        else:
            if len(alternate_references) > MAX_CHECKED_REFERENCES:
                raise ReferenceSelectionError("too many reference combinations to qualify")
            options = {}
            for name, alternate in alternate_references:
                path = staged / name
                if Path(name).name != name or path in options or path not in references_by_name or not path.is_file():
                    raise ReferenceSelectionError("the reference to qualify was not staged uniquely")
                options[path] = (references[name], alternate)
            compiled = None
            for choices in product(*options.values()):
                target.unlink(missing_ok=True)
                for path, value in zip(options, choices):
                    path.write_bytes(value)
                try:
                    candidate = compile_once()
                except ManagedCompileError as error:
                    raise ReferenceSelectionError("a reference combination did not compile") from error
                if compiled is not None and compiled != candidate:
                    raise ReferenceSelectionError("the reference choices produce different assemblies")
                compiled = candidate
        if reference_public_key is not None:
            return compiled
        try:
            return pad_string_lengths(retarget_metadata_version(compiled))
        except VersionResourceError as error:
            raise ManagedCompileError(str(error)) from error
