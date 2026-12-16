from __future__ import annotations

from collections import defaultdict, deque
from hashlib import sha256
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
from typing import Any, Callable, Sequence

from simplwin_fsio import windows_cannot_store
from smw_parser.bounded_io import read_bounded
from smw_parser.module_inline import decode_shifted_module_body, plaintext_region
from smw_parser.parse_smw import RawDocument

from .adopt import MAX_FILE_BYTES, MAX_FILES, ProjectAdoptError, _regular_file
from .input_references import discover_references
from .native_intake import MODULE_AMBIGUOUS, MODULE_LOCATION, MODULE_MISSING, NativeIntakeError


class UserModuleSearch:
    def __init__(self, program: Path, macros: Path | None, splus: Path | None, library_files: set[str], *, imported=None):
        self.program = program
        self.roots = {".umc": macros, ".usp": splus, ".ush": splus, ".usl": splus, ".clz": splus}
        self.indexes: dict[Path, dict[str, list[Path]]] = {}
        self.origins: dict[Path, str] = {}
        self.library_files = library_files
        self.imported = imported or {}

    def _lookup(self, directory: Path, name: str) -> Path | None:
        if directory not in self.indexes:
            if directory.is_symlink() or not directory.is_dir():
                raise NativeIntakeError(MODULE_LOCATION, f"module search directory must be a regular directory: {directory}")
            index = defaultdict(list)
            try:
                for path in directory.iterdir():
                    if path.suffix.casefold() in self.roots:
                        index[path.name.casefold()].append(path)
            except OSError as exc:
                raise NativeIntakeError(MODULE_LOCATION, f"cannot inspect module search directory: {directory}") from exc
            self.indexes[directory] = index
        matches = self.indexes[directory].get(name.casefold(), [])
        if len(matches) > 1:
            raise NativeIntakeError(MODULE_AMBIGUOUS, f"case-colliding module names in the same search directory: {name}")
        if not matches:
            return None
        try:
            return _regular_file(matches[0], "referenced module")
        except (ProjectAdoptError, OSError) as exc:
            raise NativeIntakeError(MODULE_LOCATION, str(exc)) from exc

    def resolve(self, name: str) -> list[Path]:
        file = PureWindowsPath(name)
        if file.name != name or windows_cannot_store(name):
            raise NativeIntakeError(MODULE_LOCATION, f"qualified module reference requires its original location: {name}")
        suffix = file.suffix.casefold()
        if suffix in {".usl", ".clz"}:
            return self._library(name, suffix)
        root = self.roots[suffix]
        for directory in (self.program, self.imported.get(suffix), root):
            if directory is None:
                continue
            if suffix == ".umc":
                paths = [self._lookup(directory, name)]
            else:
                header = self._lookup(directory, file.with_suffix(".ush").name)
                body = self._lookup(directory, file.with_suffix(".usp").name)
                if header and not body:
                    raise NativeIntakeError(MODULE_MISSING, f"selected SIMPL+ interface lacks its source: {header.name}")
                if body and not header and directory != self.program:
                    raise NativeIntakeError(MODULE_MISSING, f"configured SIMPL+ source lacks its interface: {body.name}")
                paths = [body, header]
            found = [path for path in paths if path is not None]
            if found:
                if directory != self.program:
                    origin = "user-modules" if suffix == ".umc" else "user-simplplus"
                    self.origins.update((path, origin) for path in found)
                return found
        if file.with_suffix(".usp" if suffix == ".ush" else suffix).name.casefold() in self.library_files:
            return []
        raise NativeIntakeError(MODULE_MISSING, f"referenced module is missing from the program and configured user directory: {name}")

    def _library(self, name: str, suffix: str) -> list[Path]:
        """Resolve a declared user library only when the available copies agree."""
        found = {}
        kind = "SIMPL#" if suffix == ".clz" else "SIMPL+"
        for directory, place in ((self.program, "the program folder"), (self.imported.get(suffix), "the imported project"),
                                 (self.roots[suffix], "the configured SIMPL+ user directory")):
            if directory is not None and (path := self._lookup(directory, name)) is not None:
                found.setdefault(path, place)
        if not found:
            # A missing managed dependency remains inspectable before a build or archive requires it.
            if suffix == ".clz" or name.casefold() in self.library_files:
                return []
            raise NativeIntakeError(MODULE_MISSING, f"Missing SIMPL+ library {name}. Restore it beside the program "
                                    "or in the configured SIMPL+ user directory.")
        limit = MAX_FILE_BYTES if suffix == ".clz" else 16 * 1024 * 1024
        if len(found) > 1 and len({sha256(read_bounded(path, maximum=limit)).digest() for path in found}) > 1:
            raise NativeIntakeError(MODULE_AMBIGUOUS, f"{kind} user library {name} differs between "
                                    + " and ".join(found.values()) + ". Keep only the copy used to compile the module.")
        path = next(iter(found))
        if path.parent != self.program:
            self.origins[path] = "user-simplplus"
        return [path]


def select_modules(
    source: Path, files: Sequence[Path], *, observed: dict[Path, str] | None = None,
    search: UserModuleSearch | None = None, stock_names: set[str] | None = None,
    series: int | Callable[[bytes], int | None] | None = None,
) -> tuple[list[Path], dict[str, Any]]:
    """Keep the folder when any dependency cannot be inspected conclusively."""
    available = {path.name.casefold(): path for path in files}
    selected: dict[str, Path] = {}
    pending = deque([source])
    inspected: set[Path] = set()
    reason: str | None = None
    total_bytes = 0
    program = b""
    library_bytes: dict[Path, bytes] = {}

    def lookup(name: str) -> bytes | None:
        if search:
            paths = search.resolve(name)
            path = paths[0] if paths else None
        else:
            path = available.get(name.casefold())
        if path is None:
            return None
        if path not in library_bytes:
            data = read_bounded(path, maximum=16 * 1024 * 1024)
            if sum(map(len, library_bytes.values())) + len(data) > 64 * 1024 * 1024:
                raise ProjectAdoptError("source library closure exceeds the bounded inspection limit")
            library_bytes[path] = data
        return library_bytes[path]

    def include(name: str, *, definition: bool = True) -> None:
        nonlocal reason
        if stock_names is not None and definition and PureWindowsPath(name).suffix.casefold() == ".cmc":
            if PureWindowsPath(name).name != name:
                raise NativeIntakeError(MODULE_LOCATION, f"stock module reference must be a library filename: {name}")
            stock_names.add(name.casefold())
            return
        suffix = PureWindowsPath(name).suffix.casefold()
        if search and suffix in search.roots and (definition or suffix != ".clz"):
            if definition:
                for path in search.resolve(name):
                    select(path)
            return
        name = PurePosixPath(name.replace("\\", "/")).name
        suffix = PurePosixPath(name).suffix.casefold()
        names = [name]
        if suffix in {".usp", ".ush"}:
            stem = str(PurePosixPath(name).with_suffix(""))
            names = [stem + ".usp", stem + ".ush"]
        elif not suffix:
            reason = "a module reference has no explicit source format"
            return
        for candidate in names:
            key = candidate.casefold()
            path = available.get(key)
            if path is None:
                if candidate.casefold().endswith(".ush"):
                    continue
                reason = "a referenced definition is outside the local module folder"
                continue
            select(path)

    def select(path: Path) -> None:
        key = path.name.casefold()
        if key not in selected:
            selected[key] = path
            if len(selected) > MAX_FILES:
                raise ProjectAdoptError("module closure exceeds the file limit")
            if path.suffix.casefold() in {".umc", ".cmc", ".usp", ".usl"}:
                pending.append(path)

    while pending and (reason is None or search is not None or stock_names is not None):
        path = pending.popleft()
        if path in inspected:
            continue
        inspected.add(path)
        try:
            raw = library_bytes[path] if path in library_bytes else read_bounded(path, maximum=16 * 1024 * 1024)
            if path == source:
                program = raw
            if observed is not None:
                observed[path] = sha256(raw).hexdigest()
            total_bytes += len(raw)
            if total_bytes > 64 * 1024 * 1024 or len(inspected) > 512:
                if search:
                    raise ProjectAdoptError("module closure exceeds the bounded inspection limit")
                reason = "module closure exceeds the bounded inspection limit"
                break
            suffix = path.suffix.casefold()
            decoded = raw if suffix == ".smw" else decode_shifted_module_body(raw)
            if suffix in {".usp", ".usl"}:
                from .ide_archive import direct_libraries

                text = decoded.decode("latin-1").upper()
                if "SIMPLPLUS_LIBRARY" in text:
                    reason = "a SIMPL+ library include requires the complete local folder"
                    continue
                if callable(series) and "#IF_" in text and "_LIBRARY" in text:
                    series = series(program)
                target = None if callable(series) else series
                sources, managed = direct_libraries(raw, lookup, series=target, stock=False if search else None)
                for library in managed:
                    include(library + ".clz")
                for library in sources:
                    include(library)
                continue
            document = RawDocument.parse_bytes(decoded if suffix == ".smw" else plaintext_region(decoded))
            if not document.blocks:
                reason = "a module definition has no inspectable source blocks"
                continue
            for block in document.blocks:
                if block.obj_type == "Sm" and block.get("SmC") in {"103", "155"} and not block.get("Nm"):
                    reason = "a module instance has no inspectable definition name"
                    break
                declarations = block.get_all("Incl")
                if search and len(declarations) > 1:
                    raise NativeIntakeError(MODULE_AMBIGUOUS, "a module include declaration is ambiguous")
                for declaration in declarations:
                    for name in re.split(r"[,;]", declaration):
                        name = name.strip()
                        if name and not name.isdecimal():
                            include(name)
            for row in discover_references(document):
                if row["usage"] != "module-instance" and row["kind"] not in {
                    "macro", "simplplus-source", "simplplus-interface", "managed-library",
                }:
                    continue
                if not row["declaration_unambiguous"] or row["contains_parent_directory"]:
                    if search and row["usage"] in {"module-instance", "module-include"}:
                        raise NativeIntakeError(MODULE_AMBIGUOUS, "a module reference is ambiguous or uses a parent directory")
                    reason = "a module reference is ambiguous or uses a parent directory"
                    break
                if search and row["usage"] == "module-instance" and not PureWindowsPath(row["declared_path"]).suffix:
                    raise NativeIntakeError(MODULE_AMBIGUOUS, "a module instance lacks an explicit source format")
                definition = row["usage"] in {"module-instance", "module-include", "device-database-reference"}
                include(row["declared_path"], definition=definition)
        except ProjectAdoptError:
            raise
        except (OSError, ValueError):
            reason = "a referenced definition cannot be inspected completely"
    chosen = list(files) if reason else [path for path in files if path.name.casefold() in selected]
    external = sorted(search.origins.keys() - set(files), key=lambda path: path.name.casefold()) if search else []
    chosen.extend(external)
    if len(chosen) > MAX_FILES:
        raise ProjectAdoptError("module closure exceeds the file limit")
    return chosen, {
        "mode": "folder-fallback" if reason else "referenced",
        "available_files": len(files) + len(external), "selected_files": len(chosen),
        "omitted_files": len(files) + len(external) - len(chosen), "fallback_reason": reason,
    }
