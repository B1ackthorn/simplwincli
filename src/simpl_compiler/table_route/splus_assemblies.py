from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import nullcontext
from contextvars import copy_context
from dataclasses import dataclass, replace
from functools import cached_property
from hashlib import sha256

from simpl_compiler import splus_source, splus_thread_pool
from simpl_compiler.splus_library import LibraryClosure, SPlusLibraryError, closure_from_assemblies, is_managed_assembly
from simpl_compiler.splus_managed import (
    FRAMEWORK_FILES, FRAMEWORK_MISMATCH, LIBRARY_SIGNATURE, CompactFrameworkError, ManagedCompileError,
    ReferenceSelectionError, ReferenceStage, compact_problem, compact_references, compile_assembly, series3_library_problem,
)
from simpl_compiler.splus_translate import (LANGUAGE_SYMBOLS, CompileSession, SPlusTranslateError, carries_socket_setup, decode_module_source,
                                            first_unlabelled_wait, is_crestron_module, tokenize, translate_module_bytes)
from smw_parser.module_inline import ModuleDecodeLimitError

from . import admission, classes, firmware
from .image import ImageBuildError
from . import splus as splusfiles
from . import splus_layout
from . import splus_nvram
from . import splus_reuse
from . import flatten as flattening
from .flatten import Flattened, Instance, ModuleFinder

SOURCE_SUFFIX = ".usp"
ASSEMBLY_SUFFIX = ".dll"
HostLoader = Callable[[], Mapping[str, bytes]]

RUNTIME_MISSING = "splus-runtime-missing"
SOURCE_MISSING = "splus-source-missing"
TRANSLATION_REFUSED = "splus-translation-refused"
COMPILE_REFUSED = "splus-compile-refused"
LIBRARY_MISSING = "simplsharp-library-missing"
LIBRARY_UNREADABLE = splus_layout.CONTAINER_UNREADABLE
LIBRARY_UNPROVEN = splus_layout.CONTAINER_UNPROVEN
HOST_FILE_MISSING = splus_layout.HOST_FILE_MISSING
LIBRARY_CONFLICT = "simplsharp-library-member-conflict"
SOURCE_LIBRARY_CONFLICT = "splus-library-member-conflict"
LIBRARY_TYPE = "simplsharp-library-type-unresolved"
SOURCE_UNREADABLE = "splus-source-unreadable"
STORAGE_UNSUPPORTED = "splus-storage-unsupported"
OUTPUT_MISSING = "splus-output-missing"
STORAGE_DISAGREES = "splus-storage-disagrees"

STORAGE_BOTH = "source-and-output"
STORAGE_SOURCE = "source"
STORAGE_OUTPUT = "output"
OUTPUT_SESSION_UNREADABLE = "splus-output-session-unreadable"
REPARSE_SESSION_UNKNOWN = "splus-reparse-session-unproven"
# Refusals that translate a module whose generated C# the vendor would retain.
_OUTPUT_SHIPPED = frozenset({splus_reuse.REFERENCE_UNSATISFIED, splus_reuse.FRAMEWORK_UNKNOWN})

_LINE = re.compile(r"^line \d+:\s*")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_COMPILER_CODE = re.compile(r"error (CS\d+)")
_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
_LIBRARY_DIRECTIVE = re.compile(r'\s*#(USER|CRESTRON)_SIMPLSHARP_LIBRARY\s+"([^"]*)"', re.IGNORECASE)


@dataclass(frozen=True)
class RuntimeFile:
    """A reference without an archive position is used only for compilation."""

    name: str
    data: bytes
    position: int | None = None


@dataclass(frozen=True)
class MeasuredLink:
    csharp_sha256: str
    references: tuple[tuple[str, bytes], ...]
    assembly: bytes
    reference_checks: tuple[splus_reuse.ReferenceCheck, ...] = ()


class _ProgramImports:
    """The translation cache keys on import order, while overload resolution uses binding order."""

    def __init__(self, bindings: LibraryClosure, assemblies: Mapping[str, bytes]) -> None:
        self._bindings = bindings
        self.assemblies = tuple(assemblies.items())

    @cached_property
    def using_namespaces(self) -> tuple[str, ...]:
        return LibraryClosure((), (), self.assemblies).using_namespaces

    def __getattr__(self, name):
        return getattr(self._bindings, name)


def _import_order(layout: splus_layout.ContainerLayout, managed: Mapping[str, bytes]) -> list[str]:
    """The vendor opens the main assembly's namespaces first, then the other linked assemblies' by file name;
    a framework assembly a container carries opens none."""

    lead = [name for name in managed if name == layout.main]
    rest = sorted((name for name in managed if name not in lead and not name.casefold().startswith("system.")), key=str.casefold)
    return [*lead, *rest]


def _program_library(
    keys: Sequence[str], layouts: Sequence[splus_layout.ContainerLayout], first_seen: dict[str, int],
    close_libraries: Callable[[Sequence[str], Mapping[str, bytes]], LibraryClosure],
) -> LibraryClosure | _ProgramImports:
    bindings: dict[str, bytes] = {}
    imports: dict[str, bytes] = {}
    for layout in layouts:
        managed = {name: layout.own[name] for name in layout.library.linked
                   if name in layout.own and is_managed_assembly(layout.own[name])}
        for name in _import_order(layout, managed):
            first_seen.setdefault(name.casefold(), len(first_seen))
        for name in sorted(_import_order(layout, managed), key=lambda name: first_seen[name.casefold()]):
            imports[name] = managed[name]
        for name in splus_layout.linked_in_closure_order(layout):
            if name in managed:
                bindings[name] = managed[name]
    resolved = close_libraries(keys, bindings)
    return resolved if tuple(bindings) == tuple(imports) else _ProgramImports(resolved, imports)


def _link(decision: splus_reuse.Decision, assembly: str, references: Mapping[str, bytes], compiler) -> bytes:
    name = assembly[:-len(ASSEMBLY_SUFFIX)]
    if not decision.reference_checks:
        return compiler(decision.link_source, name, references)
    alternatives = []
    for check in decision.reference_checks:
        selected = references.get(check.name)
        if selected is None or sha256(selected).hexdigest() != check.primary_sha256:
            raise ReferenceSelectionError("the selected reference changed")
        alternatives.append((check.name, check.alternate))
    try:
        return compiler(decision.link_source, name, references, alternate_references=alternatives)
    except ReferenceSelectionError as error:
        cause = error.__cause__
        if isinstance(cause, ManagedCompileError) and splus_thread_pool.FILE.casefold() in _missing_references(cause):
            if not any(file.casefold() == splus_thread_pool.FILE.casefold() for file in references):
                raise cause from None
        raise


class SplusRefused(ValueError):
    def __init__(self, refusals: list[admission.Refusal]) -> None:
        super().__init__("compiled modules are outside the route")
        self.refusals = refusals


def _identity(name: str) -> str:
    return sha256(b"simplwin.table-route-module/v1\x00" + name.casefold().encode("utf-8")).hexdigest()


def _mask(match: "re.Match[str]") -> str:
    """A quoted operator or punctuation mark spells the language and stays; anything else may be the source's own and is masked."""

    text = match.group(0)
    return text if text[1:-1] in LANGUAGE_SYMBOLS else "'?'"


def _cause(error: Exception | str) -> str:
    # A fault the vendor's compiler numbers keeps its line, which the programmer needs to find it.
    text = str(error) if getattr(error, "vendor_code", None) is not None else _LINE.sub("", str(error))
    return _QUOTED.sub(_mask, text).strip()[:200]


def _missing_library(source: str, keys: Sequence[str]) -> str:
    """Where the first library directive naming one of ``keys`` stands, and the vendor's number where it gives one."""
    wanted = {key.casefold() for key in keys}
    lines = _COMMENT.sub(lambda match: "\n" * match.group().count("\n"), source).splitlines()
    for number, line in enumerate(lines, 1):
        match = _LIBRARY_DIRECTIVE.match(line)
        if not match or match.group(2).strip().casefold() not in wanted:
            continue
        if match.group(1).casefold() == "user":
            return f"line {number}: the build's inputs do not hold the SIMPL# library the module names"
        # The vendor numbers a stock library its database lacks, at the line its reader has reached: the next token's.
        reached = next((after for after, rest in enumerate(lines[number:], number + 1) if rest.strip()), number)
        return f"line {reached}: error 1702: the Crestron database does not hold the SIMPL# library the module names"
    return ""


def _compile_cause(error: ManagedCompileError) -> str:
    codes = sorted(set(_COMPILER_CODE.findall(error.diagnostics)))
    return ", ".join(codes) if codes else "no diagnostic"


def _module_error(code: str, name: str, error: Exception | str) -> admission.Refusal:
    managed = isinstance(error, ManagedCompileError)
    diagnostic = error.diagnostics if managed else str(error)
    identifiers = re.findall(r"'([\w.$#]+)(?:, Version=[^']+)?'", diagnostic)
    if managed:
        identifiers.extend(f"{assembly}.dll" for assembly in re.findall(r"assembly '([\w.$-]+), Version=", diagnostic))
    return admission.refusal(code, [_identity(name)], _compile_cause(error) if managed else _cause(error),
                             details=tuple(dict.fromkeys([name, *identifiers])))


def _missing_references(error: ManagedCompileError) -> set[str]:
    names = re.findall(r"error CS0012:[^\r\n]*?reference to assembly '([\w.$-]+),", error.diagnostics)
    return {(name + ASSEMBLY_SUFFIX).casefold() for name in names}


def _compile_error(name: str, error: ManagedCompileError, runtime: Sequence[RuntimeFile],
                   references: Mapping[str, bytes]) -> admission.Refusal:
    if isinstance(error, CompactFrameworkError):
        return _module_error(FRAMEWORK_MISMATCH, name, str(error))
    finding = _module_error(COMPILE_REFUSED, name, error)
    needed = _missing_references(error)
    if not needed:
        return finding
    version = next((file.data for file in runtime
                    if splus_reuse.version_identity(file.name) == splus_reuse.PINNED_VERSION.file), b"")
    missing = splus_reuse.missing_compile_references(version, references)
    pool = splus_thread_pool.FILE
    if pool.casefold() in needed and pool.casefold() not in {file.casefold() for file in (*references, *missing)}:
        missing.append(pool)
    return replace(finding, missing_compile_references=tuple(file for file in missing if file.casefold() in needed))


def _project_output(project: splus_reuse.ProjectOutputs, assembly: str) -> bytes:
    """The output assembly the project's folder holds for a module, by the case-insensitive name Windows gives it."""

    for entry in project.work.iterdir():
        if entry.name.casefold() == assembly.casefold():
            return entry.read_bytes()
    raise OSError(assembly)


def _reparse_waits(source: bytes, *, series: int | None = None) -> int:
    """Count live unlabelled WAIT headers when the compiler parses a module but keeps its old C#."""

    tokens, _ = tokenize(decode_module_source(source), series=series)
    if any(token.kind == "conditional" for token in tokens):
        raise SPlusTranslateError("conditional WAIT count is unproven")
    count = 0
    for i, token in enumerate(tokens):
        if token.kind != "name" or token.value.casefold() != "wait":
            continue
        if tokens[i + 1].value != "(":
            raise SPlusTranslateError("unrecognized WAIT header")
        stack = [")"]
        labelled = False
        for j in range(i + 2, len(tokens)):
            part = tokens[j]
            if part.kind != "sym":
                continue
            if part.value in ("(", "["):
                stack.append(")" if part.value == "(" else "]")
            elif part.value in (")", "]"):
                if stack.pop() != part.value:
                    raise SPlusTranslateError("unbalanced WAIT header")
                if not stack:
                    break
            elif part.value == "," and len(stack) == 1:
                if tokens[j + 1].kind != "name" or tokens[j + 2].value != ")":
                    raise SPlusTranslateError("unrecognized WAIT label")
                labelled = True
        else:
            raise SPlusTranslateError("incomplete WAIT header")
        count += not labelled
    return count


def compiled_modules(flat: Flattened) -> list[str]:
    """Distinct compiled-module source names, in first-use order."""

    seen: dict[str, None] = {}
    for instance in flat.instances:
        if instance.compiled:
            seen.setdefault(instance.block.get("Nm", "") or "", None)
    return list(seen)


def _source_libraries(finder: ModuleFinder, data: bytes) -> splus_source.Sources | None:
    try:
        text = decode_module_source(data)
    except ModuleDecodeLimitError as exc:
        raise SPlusTranslateError(str(exc)) from exc
    return splus_source.resolve(text, getattr(finder, "source_library", None), series=finder.series)


def _instances(flat: Flattened, name: str) -> list[Instance]:
    return [item for item in flat.instances if item.compiled and (item.block.get("Nm", "") or "") == name]


def _reuse_evidence(
    keys: Sequence[str], runtime: Sequence[RuntimeFile], containers: Mapping[str, bytes]
) -> tuple[dict[str, bytes], dict[str, bytes], dict[str, bytes]]:
    """What a module's output is held against before it is reused: compile references, shipped assemblies, library members."""

    shipped = [item.name for item in sorted((item for item in runtime if item.position is not None), key=lambda item: item.position)]
    references = {item.name: item.data for item in runtime if item.name.casefold().endswith(ASSEMBLY_SUFFIX) and is_managed_assembly(item.data)}
    shipped_assemblies = {name: references[name] for name in shipped if name in references}
    members: dict[str, bytes] = {}
    for key in keys:
        if key.casefold() not in containers:
            raise splus_layout.ContainerError(LIBRARY_MISSING, "a linked library is not in the lock")
        layout = splus_layout.layout(splus_layout.read_members(containers[key.casefold()]), key=key, runtime=shipped, rules=splus_layout.PINNED)
        for member, data in layout.assemblies.items():
            if is_managed_assembly(data):
                references.setdefault(member, data)
        members.update({member: data for member, data in splus_layout.own_assemblies(layout).items() if is_managed_assembly(data)})
    return references, shipped_assemblies, members


class _CompileReferences:
    def __init__(self, runtime: Sequence[RuntimeFile], load_hosts: HostLoader | None, series=None, steps=None):
        self.runtime = runtime
        self.load_hosts = load_hosts
        self.series = series
        self.steps = steps

    @cached_property
    def compact(self):
        return compact_references()

    def compile(self, source, name, references, **options):
        if self.series == 3:
            options["compact_framework"] = self.compact
        compiler = self.steps.compile if self.steps is not None else compile_assembly
        return compiler(source, name, references, **options)

    @cached_property
    def hosts(self):
        return self.load_hosts() if self.load_hosts else {}

    @cached_property
    def stand_in(self) -> bytes | None:
        supplied = [(file.name, file.data) for file in self.runtime]
        supplied.extend(self.hosts.items())
        if any(name.casefold() == splus_thread_pool.FILE.casefold() for name, _ in supplied):
            return None
        try:
            return splus_thread_pool.identify(supplied).build()
        except (SPlusLibraryError, ManagedCompileError):
            # Roslyn can still compile a module that never uses the missing delegate.
            return None

    def select(self, references: dict[str, bytes]) -> tuple[dict[str, bytes], str]:
        by_name = {name.casefold(): data for name, data in self.hosts.items()}
        selected = {file.name: by_name.get(file.name.casefold(), references[file.name])
                    for file in self.runtime if file.name in references}
        present = {name.casefold() for name in selected}
        for name, data in self.hosts.items():
            if name.casefold() not in present and name.casefold().endswith(ASSEMBLY_SUFFIX) and is_managed_assembly(data):
                selected.setdefault(name, data)
        for name, data in references.items():
            selected.setdefault(name, data)
        pool = splus_thread_pool.FILE
        if any(name.casefold() == pool.casefold() for name in selected):
            return selected, "supplied"
        if self.stand_in is not None:
            selected[pool] = self.stand_in
            return selected, "stand-in"
        return selected, ""


def settle_storage(
    flat: Flattened,
    finder: ModuleFinder,
    runtime: Sequence[RuntimeFile],
    containers: Mapping[str, bytes],
    project: splus_reuse.ProjectOutputs | None = None,
    measured_links: dict[str, MeasuredLink] | None = None,
    steps=None,
    load_hosts: HostLoader | None = None,
) -> list[admission.Refusal]:
    """Measure the exact output assembly when the source rule cannot determine stored memory."""

    refusals: list[admission.Refusal] = []
    compile_inputs = _CompileReferences(runtime, load_hosts, finder.series, steps)
    for name in compiled_modules(flat):
        instances = _instances(flat, name)
        first = instances[0]
        if first.stored is not None:
            continue
        subject = _identity(name)
        source = finder.find(name)
        if source is None or first.storage_cause == flattening.SOURCE_MISSING:
            refusals.append(admission.refusal(SOURCE_MISSING, [subject]))
            continue
        if first.storage_cause == flattening.SOURCE_UNREADABLE:
            refusals.append(admission.refusal(SOURCE_UNREADABLE, [subject]))
            continue
        if first.storage_cause == flattening.SOURCE_REGION_UNRESOLVED:
            refusals.append(_module_error(TRANSLATION_REFUSED, name, first.storage_case))
            continue
        try:
            source_bytes = source.read_bytes()
            sources = _source_libraries(finder, source_bytes)
        except SPlusTranslateError as error:
            refusals.append(_module_error(TRANSLATION_REFUSED, name, error))
            continue
        except OSError:
            refusals.append(admission.refusal(SOURCE_UNREADABLE, [subject]))
            continue
        try:
            references, shipped, members = _reuse_evidence(first.libraries, runtime, containers)
        except splus_layout.ContainerError as error:
            refusals.append(admission.refusal(OUTPUT_MISSING, [subject], error.code))
            continue
        except SPlusLibraryError:
            refusals.append(admission.refusal(OUTPUT_MISSING, [subject], LIBRARY_UNREADABLE))
            continue
        assembly = classes.compiled_module_library(name)
        current, decision = splus_reuse.decide(
            name=name,
            source=source,
            source_bytes=source_bytes,
            assembly=assembly,
            outputs=project,
            references=references,
            shipped=shipped,
            libraries=members,
            load_hosts=load_hosts,
            containers={key.casefold(): containers[key.casefold()] for key in first.libraries},
            source_libraries=sources is not None,
        )
        if decision.link_source is not None:
            references, _ = compile_inputs.select(references)
            try:
                current = _link(decision, assembly, references, compile_inputs.compile)
            except ReferenceSelectionError:
                refusals.append(admission.refusal(OUTPUT_MISSING, [subject], splus_reuse.LINK_REFERENCE_UNPROVEN))
                continue
            except ManagedCompileError as error:
                refusals.append(_compile_error(name, error, runtime, references))
                continue
            if measured_links is not None:
                measured_links[assembly] = MeasuredLink(decision.csharp_sha256, tuple(references.items()), current, decision.reference_checks)
        if current is None:
            refusals.append(admission.refusal(OUTPUT_MISSING, [subject], decision.reason))
            continue
        try:
            figure = splus_nvram.claim(current)
        except splus_nvram.OutputStorageError as error:
            refusals.append(admission.refusal(STORAGE_UNSUPPORTED, [subject], error.detail))
            continue
        digest = decision.sha256 or sha256(current).hexdigest()
        for instance in instances:
            instance.stored = figure
            instance.stored_from = digest
    return refusals


def _storage_evidence(
    flat: Flattened, modules: Mapping[str, bytes], decisions: Sequence[splus_reuse.Decision]
) -> tuple[list[splus_reuse.Decision], list[admission.Refusal]]:
    """An output-derived size applies only to the assembly that supplied it."""

    settled: list[splus_reuse.Decision] = []
    refusals: list[admission.Refusal] = []
    for decision in decisions:
        instance = _instances(flat, decision.module)[0]
        subject = _identity(decision.module)
        if instance.stored_from:
            if decision.outcome not in (splus_reuse.REUSED, splus_reuse.RELINKED) or decision.sha256 != instance.stored_from:
                refusals.append(admission.refusal(OUTPUT_MISSING, [subject], decision.reason))
            settled.append(replace(decision, storage=STORAGE_OUTPUT))
            continue
        try:
            figure = splus_nvram.claim(modules[classes.compiled_module_library(decision.module)])
        except splus_nvram.OutputStorageError:
            settled.append(replace(decision, storage=STORAGE_SOURCE))
            continue
        if figure != instance.stored:
            refusals.append(admission.refusal(STORAGE_DISAGREES, [subject]))
        settled.append(replace(decision, storage=STORAGE_BOTH))
    return settled, refusals


COMPILE_WORKERS_ENV = "SIMPLWIN_SPLUS_COMPILE_WORKERS"


def _compile_workers() -> int:
    override = os.environ.get(COMPILE_WORKERS_ENV)
    if override is not None:
        if not override.isascii() or not override.isdecimal() or int(override) < 1:
            raise ValueError(f"{COMPILE_WORKERS_ENV} must be a positive integer")
        return int(override)
    try:
        available = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        available = getattr(os, "process_cpu_count", os.cpu_count)()
    return min(9, available or 1)


_ModuleResult = tuple[splus_reuse.Decision, bytes] | admission.Refusal


def _compile_translated(compiler, decision, csharp, assembly, references, runtime) -> _ModuleResult:
    try:
        return decision, compiler(csharp, assembly[:-len(ASSEMBLY_SUFFIX)], references)
    except ManagedCompileError as error:
        return _compile_error(decision.module, error, runtime, references)


def build_inputs(
    flat: Flattened,
    finder: ModuleFinder,
    runtime: Sequence[RuntimeFile],
    containers: Mapping[str, bytes],
    project: splus_reuse.ProjectOutputs | None = None,
    measured_links: Mapping[str, MeasuredLink] | None = None,
    steps=None,
    load_hosts: HostLoader | None = None,
) -> splusfiles.SplusInputs:
    refusals: list[admission.Refusal] = []
    shipped = sorted((item for item in runtime if item.position is not None), key=lambda item: item.position)
    shipped_names = [item.name for item in shipped]
    by_name = {item.name: item.data for item in runtime}
    folded = {name.casefold(): name for name in by_name}
    references = {name: data for name, data in by_name.items() if name.casefold().endswith(ASSEMBLY_SUFFIX) and is_managed_assembly(data)}
    shipped_assemblies = {name: references[name] for name in shipped_names if name in references}
    owned: dict[str, bytes] = {}
    modules: dict[str, bytes] = {}
    source_assemblies: dict[str, bytes] = {}
    source_owners: dict[str, tuple[str, str]] = {}
    source_links: dict[str, tuple[str, ...]] = {}
    decisions: list[splus_reuse.Decision] = []
    names = compiled_modules(flat)
    compile_inputs = _CompileReferences(runtime, load_hosts, finder.series if names else None, steps)
    libraries: dict[str, splusfiles.Library] = {}
    laid_out: dict[str, splus_layout.ContainerLayout | splus_layout.ContainerError] = {}
    if not runtime:
        refusals.append(admission.refusal(RUNTIME_MISSING, ["runtime"]))

    def lay_out(key: str) -> splus_layout.ContainerLayout:
        """One library's layout, computed once; its own files must agree with every library laid out before it."""

        if key.casefold() not in laid_out:
            try:
                members = splus_layout.read_members(containers[key.casefold()])
                found = splus_layout.layout(members, key=key, runtime=shipped_names, rules=splus_layout.PINNED)
                absent = [name for name in found.host if name.casefold() not in folded]
                if absent and load_hosts is not None:
                    host = {name.casefold(): data for name, data in load_hosts().items()}
                    for name in absent:
                        if name.casefold() in host:
                            by_name[name] = host[name.casefold()]
                            folded[name.casefold()] = name
                    absent = [name for name in absent if name.casefold() not in folded]
                if absent:
                    raise splus_layout.ContainerError(HOST_FILE_MISSING, f"{len(absent)} host file(s) not in the runtime role",
                                                      missing=tuple(absent))
                if finder.series == 3:
                    supplied = {**found.own, **{name: by_name[folded[name.casefold()]] for name in found.host}}
                    managed = {
                        member: data for member, data in supplied.items()
                        if member == found.main or (member.casefold().endswith(ASSEMBLY_SUFFIX) and is_managed_assembly(data))
                    }
                    if problem := series3_library_problem(managed):
                        member, code, detail = problem
                        raise splus_layout.ContainerError(code, detail, missing=(key, member))
                merged = {}
                for member, data in found.own.items():
                    kept = owned.get(member, data)
                    if kept != data:
                        kept = splus_layout.prefer(kept, data)
                        if kept is None:
                            raise splus_layout.ContainerError(LIBRARY_CONFLICT, "two libraries supply one file name in builds that cannot be ordered")
                        data = kept
                    merged[member] = data
                owned.update(merged)
                laid_out[key.casefold()] = found
            except splus_layout.ContainerError as error:
                laid_out[key.casefold()] = error
        result = laid_out[key.casefold()]
        if isinstance(result, splus_layout.ContainerError):
            raise result
        return result

    # Socket setup and wait numbering carry across translations in first-use order.
    session = CompileSession()
    assembly_order: dict[str, int] = {}
    wait_counter_known = True
    module_names = {classes.compiled_module_library(name).casefold() for name in names}

    def compile_libraries(sources, translated, assembly, inputs):
        reserved = FRAMEWORK_FILES | module_names | {key.casefold() for key in (*inputs, *owned, *by_name)}
        for source_name, csharp in translated.source_libraries.items():
            member = classes.compiled_module_library(source_name)
            key = member.casefold()
            identity = (source_name, csharp)
            if key in reserved or source_owners.get(key, identity) != identity:
                raise SPlusTranslateError(f"SIMPL+ library assembly {member!r} collides with another build input")
            if key not in source_owners:
                data = compile_inputs.compile(csharp, member[:-4], inputs)
                # A static helper can reference just the supplied runtime, without a direct core reference.
                if finder.series == 3 and (problem := compact_problem(data, require_core=False)):
                    raise CompactFrameworkError(problem)
                source_owners[key] = identity
                source_assemblies[member] = data
            inputs[member] = source_assemblies[member]
        source_links[assembly] = tuple(classes.compiled_module_library(item) for item in sources.order)

    def prepare(name: str, executor: ThreadPoolExecutor | None) -> _ModuleResult | Future[_ModuleResult] | None:
        nonlocal wait_counter_known
        subject = _identity(name)
        source = finder.find(name)
        if source is None:
            return admission.refusal(SOURCE_MISSING, [subject])
        if not runtime:
            return None
        instance = next(item for item in flat.instances if item.compiled and (item.block.get("Nm", "") or "") == name)
        keys = splusfiles.instance_libraries(instance)
        missing = [key for key in keys if key.casefold() not in containers]
        if missing:
            try:
                cause = _missing_library(decode_module_source(source.read_bytes()), missing)
            except (OSError, ValueError):
                cause = ""
            return admission.refusal(LIBRARY_MISSING, [subject], cause, details=(name, *missing))
        try:
            layouts = [lay_out(key) for key in keys]
            closure = None
            if layouts:
                close_libraries = steps.closure if steps is not None else closure_from_assemblies
                closure = _program_library(keys, layouts, assembly_order, close_libraries)
        except splus_layout.ContainerError as error:
            finding = admission.refusal(error.code, [subject], error.detail, details=(name, *error.missing))
            if error.code in (FRAMEWORK_MISMATCH, LIBRARY_SIGNATURE):
                key, member = error.missing
                if all(re.fullmatch(r"[\w(][\w .()+-]{0,239}", part) for part in (key, member)):
                    return replace(finding, incompatible_library=(key + ".clz", member))
            return finding
        except SPlusLibraryError as error:
            return _module_error(LIBRARY_UNREADABLE, name, error)
        for key, layout in zip(keys, layouts):
            libraries[key] = layout.library
        assembly = classes.compiled_module_library(name)
        compile_references = dict(references)
        library_members: dict[str, bytes] = {}
        for layout in layouts:
            for member, data in layout.assemblies.items():
                if is_managed_assembly(data):
                    compile_references.setdefault(member, data)
            library_members.update({member: data for member, data in splus_layout.own_assemblies(layout).items() if is_managed_assembly(data)})
        try:
            source_bytes = source.read_bytes()
            sources = _source_libraries(finder, source_bytes)
        except SPlusTranslateError as error:
            return _module_error(TRANSLATION_REFUSED, name, error)
        except OSError:
            return admission.refusal(SOURCE_MISSING, [subject])
        current, decision = splus_reuse.decide(
            name=name,
            source=source,
            source_bytes=source_bytes,
            assembly=assembly,
            outputs=project,
            references=compile_references,
            shipped=shipped_assemblies,
            libraries=library_members,
            load_hosts=load_hosts,
            containers={key.casefold(): containers[key.casefold()] for key in keys},
            source_libraries=sources is not None,
        )
        if decision.reparsed:
            session.generate()
            if wait_counter_known:
                try:
                    session.number_waits(_reparse_waits(source_bytes, series=finder.series))
                except SPlusTranslateError:
                    wait_counter_known = False
        if current is not None:
            return decision, current
        retained_session = decision.reason in _OUTPUT_SHIPPED
        if decision.link_source is not None:
            link_references, pool = compile_inputs.select(compile_references)
            measured = (measured_links or {}).get(assembly)
            if measured is not None:
                if (decision.csharp_sha256, tuple(link_references.items()), decision.reference_checks) != (
                        measured.csharp_sha256, measured.references, measured.reference_checks):
                    return admission.refusal(OUTPUT_MISSING, [subject], "measured-relink-inputs-differ")
                linked = measured.assembly
            else:
                try:
                    linked = _link(decision, assembly, link_references, compile_inputs.compile)
                except ReferenceSelectionError:
                    linked = None
                    retained_session = True
                    decision = splus_reuse.Decision(name, splus_reuse.TRANSLATED, splus_reuse.LINK_REFERENCE_UNPROVEN,
                                                    reparsed=decision.reparsed)
                except ManagedCompileError as error:
                    return _compile_error(name, error, runtime, link_references)
            if linked is not None:
                return replace(decision, link_source=None, sha256=sha256(linked).hexdigest(),
                               thread_pool_reference=pool), linked
        module_session = session
        if retained_session:
            try:
                output = _project_output(project, assembly)
                module_session = CompileSession(carries_socket_setup(output), first_unlabelled_wait(output))
            except (OSError, SPlusLibraryError):
                return admission.refusal(OUTPUT_SESSION_UNREADABLE, [subject])
        stem = name.rsplit(".", 1)[0] if "." in name else name
        first_wait = session.unlabelled_waits
        try:
            options = dict(stem=stem, simplsharp=closure, session=module_session, crestron_module=is_crestron_module(name),
                           series=(finder.series,) if finder.series is not None else None)
            if sources is not None:
                translated = sources.translate(**options)
            else:
                translate = steps.translate if steps is not None else translate_module_bytes
                translated = translate(source_bytes, **options)
        except SPlusTranslateError as error:
            return _module_error(TRANSLATION_REFUSED, name, error)
        except SPlusLibraryError as error:
            return _module_error(LIBRARY_TYPE, name, error)
        except Exception as error:  # noqa: BLE001 - a translator fault is a refusal of that module, never a crash mid-build
            return admission.refusal(TRANSLATION_REFUSED, [subject], f"translator fault: {type(error).__name__}")
        if module_session is session and not wait_counter_known and session.unlabelled_waits != first_wait:
            return admission.refusal(REPARSE_SESSION_UNKNOWN, [subject])
        try:
            compile_references, pool = compile_inputs.select(compile_references)
            if sources is not None:
                compile_libraries(sources, translated, assembly, compile_references)
        except SPlusTranslateError as error:
            return _module_error(SOURCE_LIBRARY_CONFLICT, name, error)
        except ManagedCompileError as error:
            return _compile_error(name, error, runtime, compile_references)
        decision = replace(decision, thread_pool_reference=pool)
        args = compile_inputs.compile, decision, translated.csharp, assembly, compile_references, runtime
        if executor is None:
            return _compile_translated(*args)
        return executor.submit(copy_context().run, _compile_translated, *args)

    # Injected steps track the calling thread's translation and reference evidence.
    workers = min(len(names), _compile_workers()) if steps is None else 1
    with ReferenceStage(), ThreadPoolExecutor(max_workers=workers) if workers > 1 else nullcontext() as executor:
        pending = []
        try:
            pending.extend(prepare(name, executor) for name in names)
        finally:
            # An earlier compiler error takes precedence over a later preparation error.
            for item in pending:
                result = item.result() if isinstance(item, Future) else item
                if isinstance(result, admission.Refusal):
                    refusals.append(result)
                elif result is not None:
                    decision, data = result
                    if finder.series == 3 and (problem := compact_problem(data)):
                        refusals.append(_module_error(FRAMEWORK_MISMATCH, decision.module, problem))
                        continue
                    modules[classes.compiled_module_library(decision.module)] = data
                    decisions.append(decision)
    if refusals:
        raise SplusRefused(refusals)
    members = dict(by_name)
    members.update(owned)
    for layout in laid_out.values():
        if isinstance(layout, splus_layout.ContainerLayout):
            members.update({name: by_name[folded[name.casefold()]] for name in layout.host})
    members.update(modules)
    if {key.casefold() for key in members}.intersection(source_owners):
        raise SplusRefused([admission.refusal(SOURCE_LIBRARY_CONFLICT, ["library"])])
    members.update(source_assemblies)
    decisions, refusals = _storage_evidence(flat, modules, decisions)
    if refusals:
        raise SplusRefused(refusals)
    try:
        minimum = firmware.runtime_minimum(runtime)
    except ImageBuildError as error:
        code, _, detail = str(error).partition(": ")
        raise SplusRefused([admission.refusal(code, ["runtime"], detail)]) from error
    return splusfiles.SplusInputs(members, libraries, shipped_names, minimum, tuple(decisions), source_links)
