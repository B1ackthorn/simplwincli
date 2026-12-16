"""Resolve SIMPL+ source libraries in the caller's locked inputs."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import PureWindowsPath
import re

from simplwin_fsio import windows_cannot_store
from smw_parser.module_inline import ModuleDecodeLimitError

from . import splus_translate as language
from .splus_translate import SPlusTranslateError, _source_error

_CANDIDATE = re.compile(r"#[ \t]*(?:user|crestron)_library\b", re.I)
_DIRECTIVE = re.compile(r'[ \t]*#[ \t]*(user|crestron)_library[ \t]+"([^"]*)"[ \t]*(?://[^\n]*|/\*.*?\*/[ \t]*)?\r?', re.I)
_CONSTANT = re.compile(r"[ \t]*#[ \t]*define_constant\b", re.I)
_TRAILING = re.compile(r"[ \t]*(?:/\*.*?\*/[ \t]*)*+(?://.*)?")
MAX_DEPTH = 32
MAX_FILES = 512
MAX_SOURCE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
Lookup = Callable[[str], tuple[str, bytes] | None]


@dataclass(frozen=True)
class Unit:
    name: str
    text: str
    imports: tuple[str, ...]
    constants: str

    @property
    def declarations(self) -> str:
        return self.constants + self.text

    def parse(self, imports: tuple[language.SourceExports, ...] = ()) -> language.Module:
        names = [helper.name for library in imports for helper in library.helpers]
        names.extend(_constants(self.constants))
        names.extend(_constants(self.text))
        return language.parse(self.text, imported_constants=self.constants, imported_names=names)


@dataclass(frozen=True)
class Sources:
    module: Unit
    # Headers use first discovery order. Compilation needs each dependency before its caller.
    order: tuple[str, ...]
    libraries: tuple[Unit, ...]

    def translate(self, *, stem, simplsharp, session, series, crestron_module) -> language.TranslationResult:
        exports = {}
        outputs = {}
        for unit in self.libraries:
            try:
                imports = tuple(exports[name] for name in unit.imports)
                module = unit.parse(imports)
                if module.field_items or module.structures:
                    raise language._vendor_error(1308, "a SIMPL+ source library cannot declare module variables or I/O")
                if module.events or module.event_handlers or module.callbacks or module.gather_handlers or module.function_main:
                    raise language._vendor_error(1003, "a SIMPL+ source library can only declare helper functions")
                if language._module_waits(module):
                    raise SPlusTranslateError("WAIT inside a SIMPL+ source library is not supported")
                library = language.translate_module(
                    module, language.mangle_stem(unit.name[:-4]).upper(), simplsharp if module.simplsharp_libraries else None,
                    series=series, library=unit.name[:-4], imports=imports,
                )
            except SPlusTranslateError as exc:
                error = SPlusTranslateError(f"library {unit.name!r}: {exc}")
                error.vendor_code = exc.vendor_code
                raise error from exc
            exports[unit.name] = language.SourceExports(library.namespace, library.class_name, tuple(module.helpers))
            outputs[unit.name] = library.csharp
        imports = tuple(exports[name] for name in self.module.imports)
        module = self.module.parse(imports)
        result = language.translate_module(
            module, language.mangle_stem(stem).upper(), simplsharp if module.simplsharp_libraries else None,
            session=session, series=series, crestron_module=crestron_module,
            imports=imports,
        )
        result.source_libraries = outputs
        return result


def _lookup(files: Mapping[str, bytes]) -> Lookup:
    names = {}
    for name in files:
        key = name.casefold()
        names[key] = None if key in names else name

    def get(name):
        key = name.casefold()
        if key not in names:
            return None
        actual = names[key]
        if actual is None:
            raise SPlusTranslateError(f"ambiguous SIMPL+ source library {name!r}")
        return actual, files[actual]

    return get


def _constants(text: str) -> dict[str, str]:
    result = {}
    for number, line in language._directive_lines(text):
        if not _CONSTANT.match(line):
            continue
        match = language._DEFINE_CONSTANT.match(line)
        if not match or not _TRAILING.fullmatch(line, match.end()):
            raise _source_error(number, 1100, "expected one literal value for #DEFINE_CONSTANT")
        name = (match[1] + match[2]).casefold()
        if name in result:
            raise _source_error(number, 1000, f"constant {name!r} is declared twice")
        result[name] = match[0] + "\n"
    return result


def resolve(text: str, files: Mapping[str, bytes] | Lookup | None, *, series: int | None) -> Sources | None:
    if not _CANDIDATE.search(text):
        return None
    get = files if callable(files) else _lookup(files or {})
    names: dict[str, str] = {}
    declared: dict[str, dict[str, str]] = {}
    ordered: list[Unit] = []
    total = 0

    def visit(name: str, source: str, depth: int) -> Unit:
        nonlocal total
        imported: dict[str, str] = {}
        direct: dict[str, None] = {}

        def include(token: str, number: int):
            nonlocal total
            match = _DIRECTIVE.fullmatch(token)
            if not match:
                if token.rstrip().endswith(";") and _DIRECTIVE.fullmatch(token.rstrip()[:-1]):
                    raise _source_error(number, 1100, "omit the semicolon after a SIMPL+ library directive")
                raise _source_error(number, 1608, "a SIMPL+ source library needs one quoted name")
            stock = match[1].casefold() == "crestron"
            stem = match[2]
            if not stem.strip():
                raise _source_error(number, 1707, "the SIMPL+ library name is empty")
            if windows_cannot_store(stem) or PureWindowsPath(stem).name != stem or stem != stem.strip():
                raise SPlusTranslateError(f"line {number}: expected a plain SIMPL+ library name, got {stem!r}")
            if stock:
                raise _source_error(number, 1702, f"#CRESTRON_LIBRARY needs an installed '{stem}.csl'. A user library cannot supply it.")
            filename = stem + ".usl"
            key = filename.casefold()
            if key in names and key not in declared:
                raise SPlusTranslateError(f"line {number}: circular SIMPL+ source library reference to {filename!r}")
            if key not in names:
                if depth >= MAX_DEPTH or len(names) >= MAX_FILES:
                    raise SPlusTranslateError("SIMPL+ source library dependency limit exceeded")
                found = get(filename)
                if found is None:
                    raise _source_error(number, 1701, f"#USER_LIBRARY needs {filename!r} in the locked inputs")
                actual, data = found
                if actual.casefold() != key or windows_cannot_store(actual):
                    raise SPlusTranslateError(f"unexpected SIMPL+ source library for {filename!r}")
                total += len(data)
                if len(data) > MAX_SOURCE_BYTES or total > MAX_TOTAL_BYTES:
                    raise SPlusTranslateError("SIMPL+ source library byte limit exceeded")
                names[key] = actual
                try:
                    child = visit(actual, language.decode_module_source(data), depth + 1)
                except ModuleDecodeLimitError as exc:
                    raise SPlusTranslateError(f"cannot decode SIMPL+ source library {actual!r}") from exc
                declared[key] = _constants(child.text)
                ordered.append(child)
            if names[key] not in direct:
                direct[names[key]] = None
                imported.update(declared[key])
            return declared[key]

        active = language.active_source(source, series=series, import_library=include)
        if imported:
            for key in _constants(active):
                if key in imported:
                    raise language._vendor_error(1000, f"constant {key!r} is already declared by a SIMPL+ library")
            total += sum(map(len, imported.values()))
            if total > MAX_TOTAL_BYTES:
                raise SPlusTranslateError("SIMPL+ source library byte limit exceeded")
        return Unit(name, active, tuple(direct), "".join(imported.values()))

    module = visit("", text, 0)
    return Sources(module, tuple(names.values()), tuple(ordered)) if ordered else None
