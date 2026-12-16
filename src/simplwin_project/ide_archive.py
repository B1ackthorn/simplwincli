from __future__ import annotations

import json
import os
import re
import tempfile
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime
from functools import cmp_to_key
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PureWindowsPath
from typing import Iterable

from simplwin_assets import canonical_json
from simplwin_fsio import windows_cannot_store
from smw_parser.integrity import IntegrityGate
from smw_parser.bounded_io import read_bounded
from smw_parser.splus_line_endings import is_source_name, with_crlf

INVENTORY_KIND = "simplwindows-archive-inputs"
FIXED = (".bin", ".spz", ".sig", ".csz", ".dip", ".lpz", ".smft", ".lpz.hash", ".spz.hash")
SETTINGS_KIND = "simplwindows-compile-preferences"


@dataclass(frozen=True)
class Preferences:
    compile_save: int = 0
    archive_on_save: bool = True
    archive_umc_on_save: bool = True
    compiled_archive: bool = True
    embed_archive: bool = True
    generate_hash: bool = True
    sig_to_lpz: bool = False
    crosspoint_file: bool = True
    archive_crosspoint_file: bool = True

    @classmethod
    def from_dict(cls, values: dict) -> Preferences:
        if not isinstance(values, dict) or values.keys() != {f.name for f in fields(cls)}:
            raise ValueError("invalid locked SIMPL Windows preferences")
        if any(type(v) is not (int if k == "compile_save" else bool) for k, v in values.items()):
            raise ValueError("invalid locked SIMPL Windows preference value")
        return cls(**values)


def stage_preferences(program: Path, folder: Path, ini: Path | None) -> Path | None:
    if ini is None:
        candidates = [p for p in program.parent.iterdir() if p.name.casefold() == "smpwin.ini"]
        if not candidates:
            return None
        if len(candidates) != 1:
            raise ValueError("ambiguous project smpwin.ini")
        ini = candidates[0]
    if ini.is_symlink() or not ini.is_file():
        raise ValueError("smpwin.ini must be a regular non-symlink file")
    data = read_bounded(ini, maximum=1024 * 1024)
    target = folder / "compile-preferences.json"
    target.write_bytes(canonical_json(asdict(preferences(data))))
    return target


def ini_section(data: bytes, name: str) -> dict[str, str]:
    """Windows profile lookups ignore case and take the first section and key."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16")
    else:
        text = data.decode("latin-1")
    result = {}
    active = False
    for line in map(str.strip, text.splitlines()):
        if line.startswith("[") and line.endswith("]"):
            if active:
                break
            active = line[1:-1].strip().casefold() == name.casefold()
        elif active and not line.startswith(";"):
            key, equals, value = line.partition("=")
            if equals:
                value = value.strip()
                if len(value) > 1 and value[:1] == value[-1:] and value[0] in ("'", '"'):
                    value = value[1:-1]
                result.setdefault(key.strip().casefold(), value.casefold())
    return result


def preferences(data: bytes) -> Preferences:
    compiler = ini_section(data, "CompilerSettings")
    user = ini_section(data, "User")
    mode = re.match(r"[+-]?\d+", user.get("compilesave", "0"))
    crosspoint = compiler.get("generatecrosspointroutefile", "true")
    return Preferences(
        compile_save=int(mode.group()) if mode else 0,
        archive_on_save=user.get("archiveonsave", "true") == "true",
        archive_umc_on_save=user.get("archiveumconsave", "true") == "true",
        compiled_archive=compiler.get("autoarchiveoncompile") != "false",
        embed_archive=compiler.get("autoincludearchiveoncompile") != "false",
        generate_hash=compiler.get("generatehash") != "false",
        sig_to_lpz=compiler.get("sigtolpz", "false") != "false",
        crosspoint_file=crosspoint != "false",
        archive_crosspoint_file=crosspoint == "true",
    )


@dataclass(frozen=True)
class ArchiveFile:
    name: str
    data: bytes
    modified: datetime
    attributes: int = 0x20
    scope: int = 1
    module: str = ""
    in_manifest: bool = True
    folder_order: int = 0


def filename(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError("project archive requires a filename")
    path = PureWindowsPath(name)
    if path.name != name or not name.isascii() or windows_cannot_store(name):
        raise ValueError("project archive requires a qualified flat Windows filename")
    return name


def manifest_value(text: str) -> str:
    """A manifest value such as a library's ``Module``, which may be a module's symbol name rather than a file."""
    if not isinstance(text, str) or not text or any(ord(c) < 32 for c in text):
        raise ValueError("project archive requires a single-line manifest value")
    try:
        text.encode("cp1252")
    except UnicodeEncodeError:
        raise ValueError("project archive manifest values must be Windows-1252 text") from None
    return text


def check_archive_panels(source: bytes, members: Iterable[str], cache: ArchiveCache | None = None) -> None:
    requirements, reason = (cache or ArchiveCache()).panels(source)
    if reason:
        raise ValueError(f"unsupported archive panel definition: {reason}")
    available = {name.casefold() for name in members}
    for _, name in requirements:
        if name.casefold() not in available:
            raise ValueError(f"archive is missing panel definition {name}; re-adopt with the panel definition beside the program")


def remote_definitions(blocks) -> dict[str, str]:
    """An EISC stores its remote system definition in a generated symbol comment."""
    names = {}
    for block in blocks:
        if block.get("ObjTp") != "Sm" or block.get("SmC") not in {"374", "548", "1160", "4356", "6419"}:
            continue
        comment = "".join(value for key, value in block.pairs if re.fullmatch(r"Cmn[0-9]+", key))
        for match in re.finditer(r"\*\*\[RSDFILE:\s*([^\r\n]*?) TIME:", comment):
            path = PureWindowsPath(match[1].strip())
            if path.suffix.casefold() != ".rsd" or ".." in path.parts:
                raise ValueError("invalid remote system definition reference")
            # Never follow the original machine's path outside the project.
            name = filename(path.name)
            names.setdefault(name.casefold(), name)
    return names


def unlisted_panels(blocks) -> set[str]:
    """Panel definition copies the manifest leaves out: those named only by panels saved before GuiExtType existed."""
    from simpl_compiler.table_route.flatten import panel_definition_references

    return _unlisted(panel_definition_references(blocks, for_archive=True)[0])


def _unlisted(requirements) -> set[str]:
    from simpl_compiler.table_route.flatten import PANEL_TYPE_KEY

    listed = {name.casefold() for panel, name in requirements if panel.get(PANEL_TYPE_KEY) is not None}
    return {name.casefold() for _, name in requirements} - listed


class ArchiveCache:
    """What a build's archives repeat for the same bytes: each member's deflate stream and the program's panels."""

    def __init__(self) -> None:
        self._streams: dict[bytes, bytes] = {}
        self._panels: dict[bytes, tuple] = {}

    def panels(self, program: bytes) -> tuple:
        found = self._panels.get(program)
        if found is None:
            from simpl_compiler.table_route.blocks import blocks_from_bytes
            from simpl_compiler.table_route.flatten import panel_definition_references

            found = self._panels[program] = panel_definition_references(blocks_from_bytes(program), for_archive=True)
        return found

    def prepare(self, contents: Iterable[bytes]) -> None:
        # Largest first: zlib releases the GIL, so the biggest member bounds the batch.
        missing = sorted({data for data in contents if data not in self._streams}, key=len, reverse=True)
        if len(missing) > 1:
            with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
                self._streams.update(zip(missing, pool.map(_deflate, missing)))
        else:
            self._streams.update((data, _deflate(data)) for data in missing)

    def stream(self, data: bytes) -> bytes:
        found = self._streams.get(data)
        if found is None:
            found = self._streams[data] = _deflate(data)
        return found


def _deflate(data: bytes) -> bytes:
    # The parameters zipfile uses for ZIP_DEFLATED at its default level.
    compressor = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
    return compressor.compress(data) + compressor.flush()


class _Replay:
    """Stands in for zipfile's compressor on a single write of the member's whole content."""

    def __init__(self, stream: bytes) -> None:
        self._stream = stream

    def compress(self, _data: bytes) -> bytes:
        stream, self._stream = self._stream, b""
        return stream

    def flush(self) -> bytes:
        return b""


def _write_deflated(archive: zipfile.ZipFile, info: zipfile.ZipInfo, data: bytes, cache: ArchiveCache) -> None:
    info.file_size = len(data)
    with archive.open(info, mode="w") as member:
        if not hasattr(member, "_compressor"):
            member.write(data)
            return
        member._compressor = _Replay(cache.stream(data))
        member.write(data)


def ide_list_order(a: str, b: str) -> int:
    """Compare matching digit runs in groups of six, as the Create Archive dialog does."""
    i = 0
    while i < len(a):
        if "0" <= a[i] <= "9":
            if i >= len(b) or not "0" <= b[i] <= "9":
                break
            left, right = re.match(r"[0-9]{1,6}", a[i:]).group(), re.match(r"[0-9]{1,6}", b[i:]).group()
            if int(left) != int(right):
                return -1 if int(left) < int(right) else 1
            # A tie in value resumes after the first name's digits in both names, as the IDE does.
            i += len(left)
            continue
        if i >= len(b) or a[i] != b[i]:
            break
        i += 1
    a, b = a.lower(), b.lower()
    return (a > b) - (a < b)


def _manual_order(members: list[ArchiveFile]) -> list[ArchiveFile]:
    # The dialog sorts full paths. The inventory keeps folder positions without disclosing workstation paths.
    compare = cmp_to_key(ide_list_order)
    ordered = sorted(members, key=lambda item: (item.folder_order, item.name.casefold()))
    return sorted(ordered, key=lambda item: (item.folder_order, compare(item.name)))


def _text_flag(data: bytes) -> int:
    # The IDE sets the ZIP text bit from the content, even for binary file extensions.
    if re.search(rb"[\x00-\x06\x0e-\x19\x1c-\x1f]", data):
        return 0
    return int(bool(re.search(rb"[\x09\x0a\x0d\x20-\xff]", data)))


def project_archive(top: str, version: str, items: list[ArchiveFile], modified: datetime, *,
                    compiled: bool, manual: bool = False, manifest_attributes: int = 0x20,
                    integrity: IntegrityGate | None = None, cache: ArchiveCache | None = None) -> bytes:
    """Write each member once. File > Create Archive sorts the ZIP while preserving manifest order."""
    cache = cache or ArchiveCache()
    filename(top)
    if manual and compiled:
        raise ValueError("a manual project archive is not a compiled archive")
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version):
        raise ValueError("the project archive requires archive-writer-version: run `simplwin project declare-installation` "
                         "and re-adopt with its --tables selector, or supply the installed IDE beside its preferences")
    stem = PureWindowsPath(top).stem
    manifest_name = stem + "_Manifest.arcv"
    if not items or items[0].name != top:
        raise ValueError("the top-level program must lead the project archive")

    if top.casefold().endswith((".smw", ".umc")):
        (integrity or IntegrityGate()).check(items[0].data)
        check_archive_panels(items[0].data, (item.name for item in items), cache)

    def block(fields):
        return "[BEGIN]\r\n" + "".join(f"  {k}={v}\r\n" for k, v in fields) + "[END]\r\n"

    manifest = [block([("ObjTp", "FSgntr"), ("Sgntr", "ArchiveManifest"), ("RelVrs", version),
                       ("IsProgram", int(top.casefold().endswith(".smw"))), ("TopLevelProgram", top)])]
    contents = {}
    for item in items:
        name = filename(item.name)
        if is_source_name(name):
            item = replace(item, data=with_crlf(item.data))
        if name.casefold() == manifest_name.casefold() or item.scope not in {1, 2}:
            raise ValueError("invalid project archive item")
        if item.in_manifest:
            fields = [("ObjTp", "ArchiveItem"), ("File", name), ("Scope", item.scope)]
            if item.module:
                fields.append(("Module", manifest_value(item.module)))
            manifest.append(block(fields))
        if name.casefold() == (stem + ".lpz").casefold():
            # The save archive lists the package in its manifest but omits the actual file.
            if not compiled and not manual:
                continue
            if manual and not item.data:
                raise ValueError("The lock contains an empty .lpz. Re-adopt the job or pass --build-result "
                                 "with the current compile-result.json.")
        previous = contents.setdefault(name.casefold(), item)
        if previous.name != name or previous.data != item.data:
            raise ValueError("ambiguous project archive filename")
    manifest_bytes = "".join(manifest).encode("cp1252")
    members = [*contents.values(), ArchiveFile(manifest_name, manifest_bytes, modified, manifest_attributes)]
    if manual:
        members = _manual_order(members)
    else:
        # The IDE appends linked remote system definitions after writing the manifest.
        members.sort(key=lambda item: item.name.casefold().endswith(".rsd"))
    cache.prepare(member.data for member in members)
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", allowZip64=False) as archive:
        for member in members:
            info = zipfile.ZipInfo(member.name, member.modified.timetuple()[:6])
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = info.create_version = 0
            info.external_attr = member.attributes
            if manual:
                info.internal_attr = _text_flag(member.data)
            _write_deflated(archive, info, member.data, cache)
    return buffer.getvalue()


def with_crlf_sources(archive: bytes) -> bytes:
    """The same archive with its plain-text SIMPL+ sources in CRLF; unchanged bytes when they already are."""
    limit = 256 * 1024 * 1024
    with zipfile.ZipFile(BytesIO(archive)) as source:
        members = source.infolist()
        if len(members) > 4096 or sum(i.file_size for i in members) > limit:
            raise ValueError("project archive exceeds the supported limit")
        sources = {i.filename: source.read(i) for i in members if is_source_name(PureWindowsPath(i.filename).name)}
        if all(with_crlf(data) == data for data in sources.values()):
            return archive
        contents = [(i, with_crlf(sources[i.filename]) if i.filename in sources else source.read(i)) for i in members]
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", allowZip64=False) as output:
        for original, data in contents:
            info = zipfile.ZipInfo(original.filename, original.date_time)
            info.compress_type = original.compress_type
            info.create_system, info.create_version = original.create_system, original.create_version
            info.external_attr = original.external_attr
            info.comment = original.comment
            output.writestr(info, data)
    return buffer.getvalue()


def disk_item(path: Path, *, data: bytes | None = None, **properties) -> ArchiveFile:
    if path.is_symlink() or not path.is_file():
        raise ValueError("archive input must be a regular non-symlink file")
    before = path.stat()
    content = read_bounded(path, maximum=64 * 1024 * 1024) if data is None else data
    after = path.stat()
    if (before.st_mtime_ns, before.st_size, before.st_ino) != (after.st_mtime_ns, after.st_size, after.st_ino):
        raise ValueError("archive input changed during capture")
    attributes = getattr(before, "st_file_attributes", 0x20)
    try:
        attributes = int(os.getxattr(path, "user.DOSATTRIB").rstrip(b"\0"), 16)
    except (AttributeError, OSError):
        pass
    return ArchiveFile(filename(path.name), content, datetime.fromtimestamp(before.st_mtime).astimezone(), attributes, **properties)


def folder_index(directory: Path) -> dict[str, Path]:
    result = {}
    for path in directory.iterdir():
        key = path.name.casefold()
        if key in result:
            raise ValueError("archive input directory has case-colliding names")
        result[key] = path
    return result


def dependencies(source: bytes, modules: Iterable[Path], graphics: Iterable[Path],
                 drivers: Iterable[tuple[Path, int]], job: Path, *, require_private: bool = False,
                 project_files: frozenset[Path] = frozenset(), associated_help=(), load=disk_item) -> list[ArchiveFile]:
    from simpl_compiler.table_route.blocks import blocks_from_bytes
    from simpl_compiler.table_route.flatten import panel_definition_references
    from simpl_compiler.splus_translate import requested_libraries
    from simplwin_toolchain.graphics_inputs import graphics_filename

    available = {p.name.casefold(): p for p in modules}
    output = []
    seen = set()
    help_files = {}
    help_records = set()
    graphics_by_name = {}
    for path in graphics:
        key = graphics_filename(path.name).casefold()
        if key in graphics_by_name and not os.path.samestat(graphics_by_name[key].lstat(), path.lstat()):
            raise ValueError("ambiguous project archive panel definition")
        graphics_by_name.setdefault(key, path)
    top_blocks = blocks_from_bytes(source)
    ir = {path.name.casefold(): (path, scope) for path, scope in drivers}
    for block in top_blocks:
        if block.get("ObjTp") == "Db" and block.get("Whc") in {"2", "4"}:
            driver = PureWindowsPath(block.get("DrF", "").strip('"')).name.casefold()
            if driver and (selected := ir.get(driver)):
                if driver not in seen:
                    output.append(load(selected[0], scope=selected[1]))
                    seen.add(driver)
            elif require_private and driver:
                raise ValueError("edited source references an IR driver outside its locked archive inputs")
    symbols = {b.get("H"): b for b in top_blocks if b.get("ObjTp") == "Sm"}
    requirements, reason = panel_definition_references(top_blocks, for_archive=True)
    if reason:
        raise ValueError(f"unsupported archive panel definition: {reason}")
    panels = {}
    referenced = set()
    unlisted = _unlisted(requirements)
    for panel, name in requirements:
        path = graphics_by_name.get(name.casefold())
        if path is None:
            raise ValueError(f"panel outside its locked archive inputs: {name}")
        panels[panel.get("DvH")] = path
        referenced.add(path)

    def relative_item(path, **properties):
        item = load(path, scope=1 if path.parent == job or path in project_files else 2, **properties)
        return replace(item, name=graphics_filename(item.name)) if path.suffix.casefold() == ".sgd" else item

    def panel_item(path):
        return relative_item(path, in_manifest=graphics_filename(path.name).casefold() not in unlisted)

    containers = {}

    def visit(blocks, level=0):
        """The IDE lists help for top-level SIMPL+ and identifies nested modules' libraries by symbol name."""
        last_module = None
        nested = []
        for block in blocks:
            if block.get("ObjTp") != "Sm":
                continue
            if level == 0 and block.get("CedH"):
                ancestor = block
                ancestry = set()
                while ancestor is not None and ancestor.get("H") not in ancestry:
                    ancestry.add(ancestor.get("H"))
                    path = panels.get(ancestor.get("DvH"))
                    if path:
                        if path.name.casefold() not in seen:
                            output.append(panel_item(path))
                            seen.add(path.name.casefold())
                        break
                    ancestor = symbols.get(ancestor.get("PrH"))
            if block.get("SmC") not in {"103", "155"}:
                continue
            name = PureWindowsPath(block.get("Nm", "")).name.casefold()
            body = available.get(name)
            if not body:
                if require_private and PureWindowsPath(name).suffix in {".umc", ".usp", ".ush"}:
                    raise ValueError("edited source references a private module outside its locked archive inputs: "
                                     + PureWindowsPath(block.get("Nm", "")).name)
                continue
            first = name not in seen
            seen.add(name)
            suffix = body.suffix.casefold()
            if suffix == ".umc":
                owner = body.name
                if first:
                    item = relative_item(body)
                    output.append(item)
                    index = folder_index(body.parent)
                    module_blocks = blocks_from_bytes(item.data)
                    help_files[name] = [p for h in dict.fromkeys(b.get("PdfHelp") for b in module_blocks
                                                                 if b.get("PdfHelp")) if (p := index.get(filename(h).casefold()))]
                    owner = visit(module_blocks, level + 1) or body.name
                    last_module = owner
                for path in help_files.get(name, ()):
                    key = (path, owner)
                    if key not in help_records:
                        output.append(relative_item(path, module=owner))
                        help_records.add(key)
            elif first and suffix in {".usp", ".ush"}:
                header = available.get(body.with_suffix(".ush").name.casefold())
                source_file = available.get(body.with_suffix(".usp").name.casefold())
                header_item = relative_item(header) if header else None
                source_item = relative_item(source_file, in_manifest=not header) if source_file else None
                output.extend(i for i in (header_item, source_item) if i)
                last_module = (header or body).name
                if header_item:
                    symbol, help_name, libraries = header_symbol(header_item.data)
                    owner = header_item.name if level == 0 else symbol or PureWindowsPath(header_item.name).stem
                else:
                    help_name, libraries = source_help(source_item.data), requested_libraries(source_item.data)
                    owner = source_file.stem + ".ush" if level == 0 else source_file.stem
                help_file = None
                if level == 0 and help_name:
                    help_file = folder_index((header or source_file).parent).get(help_name.casefold())
                if help_file and (help_file, owner) not in help_records:
                    output.append(relative_item(help_file, module=owner))
                    help_records.add((help_file, owner))
                # getProgramFiles adds a header's user libraries after its help and before its SIMPL# libraries, with
                # the same owner and the same once-per-archive rule, and skips one whose file does not exist.
                if header_item:
                    listed = header_user_libraries(header_item.data)
                else:
                    def source_input(leaf):
                        entry = available.get(leaf.casefold())
                        return relative_item(entry).data if entry else None

                    listed, libraries = _source_dependencies(source_item.data, source_input)
                used = []
                for library_file in [*listed, *(library + ".clz" for library in libraries)]:
                    container = available.get(library_file.casefold())
                    if container is None or PureWindowsPath(library_file).name != library_file:
                        continue
                    key = container.name.casefold()
                    if key not in seen:
                        containers[key] = relative_item(container, module=owner)
                        output.append(containers[key])
                        seen.add(key)
                    used.append(containers[key])
                # For nested user modules, getProgramFiles repeats SIMPL+ sources and libraries at the end.
                if source_item and level >= 2:
                    nested.append((source_item, used))
        for source_item, used in nested:
            output.append(replace(source_item, in_manifest=True))
            output.extend(replace(container, module="") for container in used)
        return last_module
    visit(top_blocks)
    for owner, path in associated_help:
        if owner.casefold() in seen and (path, owner) not in help_records:
            output.append(relative_item(path, module=owner))
            help_records.add((path, owner))
    output.extend(panel_item(path) for path in graphics_by_name.values()
                  if path in referenced and path.name.casefold() not in seen)
    if linked := remote_definitions(top_blocks):
        local = folder_index(job)
        output.extend(load(local[key], in_manifest=False) for key in linked if key in local)
    return output


def _symbol_block(data: bytes):
    from simpl_compiler.table_route.blocks import blocks_from_bytes

    return next((b for b in blocks_from_bytes(data) if b.get("ObjTp") == "Symbol"), None)


def header_symbol(data: bytes) -> tuple[str, str, list[str]]:
    symbol = _symbol_block(data)
    if symbol is None:
        return "", "", []
    return (symbol.get("Name", ""), symbol.get("PdfHelp", "").strip(),
            [value for key, value in symbol.pairs if re.fullmatch(r"clz[0-9]+", key)])


def header_user_libraries(data: bytes) -> list[str]:
    """The ``.usl`` files a compiled header lists as ``UslN``, as written, which may include a folder.

    The SIMPL+ compiler records each ``#USER_LIBRARY`` name there with its extension added."""
    symbol = _symbol_block(data)
    pairs = symbol.pairs if symbol else ()
    listed = (value.strip() for key, value in pairs if re.fullmatch(r"usl[0-9]+", key, re.I))
    return [value for value in listed if value.casefold().endswith(".usl")]


_USER_LIBRARY = re.compile(r'\s*#\s*USER_LIBRARY\s+"([^"\r\n]*)"', re.I)


def user_libraries(data: bytes) -> list[str]:
    return direct_libraries(data)[0]


def direct_libraries(data: bytes, lookup=None, *, series: int | None = None, stock: bool | None = None):
    """Resolve active .usl and .clz imports without requiring the module body to compile."""
    from simpl_compiler import splus_source
    from simpl_compiler.splus_translate import (
        _PREPROCESSOR_TOKEN, SPlusTranslateError, active_source, decode_module_source, library_names, remove_marked_spans,
    )

    def source(name):
        contents = lookup(name) if lookup else None
        return (name, contents) if contents is not None else None

    text = decode_module_source(data)
    try:
        if re.search(r"#IF_(?:NOT_)?DEFINED\b", text, re.I):
            resolved = splus_source.resolve(text, source, series=series)
            if resolved:
                return list(resolved.module.imports), library_names(resolved.module.text, stock=stock)
        text = active_source(text, series=series)
    except SPlusTranslateError:
        # An existing interface can still travel with source outside the compiler subset.
        text = remove_marked_spans(text.removeprefix("\ufeff"))

    found = {}
    for token in _PREPROCESSOR_TOKEN.finditer(text):
        if token.lastgroup == "source_library" and (match := _USER_LIBRARY.match(token.group())) and (name := match[1].strip()):
            found.setdefault(name.casefold(), name + ".usl")
    return list(found.values()), library_names(text, stock=stock)


def _source_dependencies(data: bytes, lookup, *, series: int | None = None):
    files = {}
    sources, managed = direct_libraries(data, lookup, series=series)
    containers = list(managed)
    pending = list(reversed(sources))
    while pending:
        name = pending.pop()
        key = name.casefold()
        if key in files:
            continue
        files[key] = name
        if PureWindowsPath(name).name != name or (source := lookup(name)) is None:
            continue
        sources, managed = direct_libraries(source, lookup, series=series)
        containers.extend(managed)
        pending.extend(reversed(sources))
    return list(files.values()), containers


def source_help(data: bytes) -> str:
    from simpl_compiler.splus_translate import decode_module_source

    found = re.findall(r'^[ \t]*#HELP_PDF_FILE[ \t]+"([^"\r\n]*)"', decode_module_source(data), re.I | re.M)
    return found[0].strip() if len(found) == 1 else ""


def _user_module_files(document: bytes):
    """Pair each required source with the file that names its dependencies."""
    from simpl_compiler.table_route.blocks import blocks_from_bytes

    for block in blocks_from_bytes(document):
        if block.get("ObjTp") != "Sm" or block.get("SmC") not in {"103", "155"}:
            continue
        name = PureWindowsPath(block.get("Nm", ""))
        suffix = name.suffix.casefold()
        if suffix == ".umc":
            yield name.name, name.name
        elif suffix in {".usp", ".ush"}:
            yield name.stem + ".usp", name.stem + ".ush"


def with_headers(items: list[ArchiveFile], series: int | None, when: datetime, attributes: int) -> list[ArchiveFile]:
    """Supply each missing header before its source because the stock IDE cannot generate it on archive import."""
    from simpl_compiler.project_build import SPlusHeaderRefusal
    from simpl_compiler.splus import SPlusSignatureError
    from simpl_compiler.splus_header import archive_header

    present = {item.name.casefold() for item in items}
    containers = {item.name: item.data for item in items if item.name.casefold().endswith(".clz")}
    source_libraries = {item.name: item.data for item in items if item.name.casefold().endswith(".usl")}
    output, refused, generated = [], {}, {}
    for item in items:
        stem = PureWindowsPath(item.name).stem
        if (not item.name.casefold().endswith(".usp") or not item.in_manifest or (stem + ".ush").casefold() in present
                or stem.casefold() in generated or item.name in refused):
            output.append(item)
            continue
        try:
            data = archive_header(item.data, item.name, series=series, containers=containers, source_libraries=source_libraries)
        except SPlusSignatureError as exc:
            refused[item.name] = str(exc)
            continue
        output += [ArchiveFile(stem + ".ush", data, when, attributes, scope=item.scope, folder_order=item.folder_order),
                   replace(item, in_manifest=False)]
        generated[stem.casefold()] = header_symbol(data)[0] or stem
    if refused:
        raise SPlusHeaderRefusal(refused)
    return [replace(item, module=generated[item.module.casefold()])
            if item.module.casefold() in generated and item.name.casefold().endswith((".usl", ".clz")) else item for item in output]


@dataclass
class ArchiveInputs:
    source: ArchiveFile
    previous: list[ArchiveFile]
    dependencies: list[ArchiveFile]
    existing: ArchiveFile | None
    writer_version: str | None = None
    source_environment: str | None = None
    executable_sha256: str | None = None
    new_attributes: int = 0x20
    available: list[ArchiveFile] = field(default_factory=list)
    crosspoint_formats: dict[str, str] = field(default_factory=dict)
    user_directories: dict[str, str] = field(default_factory=dict)

    def module_folders(self, source_identity: str) -> dict[str, str]:
        project = PureWindowsPath(source_identity)
        parent = str(project.parent) if project.drive else source_identity.rpartition("/")[0]
        return {**self.user_directories, **{item.name.casefold(): parent for item in [*self.dependencies, *self.available]
                                           if item.scope == 1 and item.name.casefold().endswith(".umc")}}

    def for_save(self, name: str, content: bytes, when: datetime) -> ArchiveInputs:
        name = filename(name)
        available = {}
        for item in [self.source, *self.dependencies, *self.available]:
            previous = available.setdefault(item.name.casefold(), item)
            if previous.name != item.name or previous.data != item.data or previous.scope != item.scope:
                raise ValueError("ambiguous locked file for a saved document")
        original = available.get(name.casefold())
        if original is None or PureWindowsPath(name).suffix.casefold() not in {".smw", ".umc"}:
            raise ValueError("a saved document must name a locked program or user module")
        top = replace(original, data=content, modified=when, scope=1, module="", folder_order=0)
        with tempfile.TemporaryDirectory(prefix="simplwin-save-") as raw:
            root = Path(raw)
            folders = {1: root / "program", 2: root / "user"}
            for folder in folders.values():
                folder.mkdir()
            paths = {}
            for item in available.values():
                path = folders[item.scope] / filename(item.name)
                path.write_bytes(item.data)
                paths[item.name.casefold()] = path
            modules = [path for path in paths.values() if path.suffix.casefold() in {".umc", ".ush", ".usp", ".usl", ".clz"}]
            graphics = [p for p in paths.values() if p.suffix.casefold() == ".sgd_"]
            ir = [(p, available[n].scope) for n, p in paths.items() if p.suffix.casefold() == ".ir"]
            help_files = [(i.module, paths[i.name.casefold()]) for i in [*self.dependencies, *self.available]
                          if i.module and i.name.casefold().endswith(".pdf")]
            selected = dependencies(content, modules, graphics, ir, folders[original.scope], require_private=True,
                                    associated_help=help_files)
        chosen = [replace(available[i.name.casefold()], scope=i.scope, module=i.module, in_manifest=i.in_manifest)
                  for i in selected]
        same_program = name.casefold() == self.source.name.casefold()
        return replace(self, source=top, previous=self.previous if same_program else [], dependencies=chosen,
                       existing=self.existing if same_program else None)

    def require_user_files(self, *, series: int | None = None) -> None:
        """Check the selected files even for unedited jobs. The IDE can skip missing dependencies."""
        from simpl_compiler.table_route.blocks import blocks_from_bytes

        archived = {item.name.casefold(): item for item in [self.source, *self.dependencies]}

        def lookup(name):
            item = archived.get(name.casefold())
            return item.data if item else None

        linked = remote_definitions(blocks_from_bytes(self.source.data))
        missing = {key: name for key, name in linked.items() if key not in archived}
        libraries = {}
        for key, item in archived.items():
            if not key.endswith((".usp", ".usl")):
                continue
            _, managed = direct_libraries(item.data, lookup, stock=False, series=series)
            for name in managed:
                library = PureWindowsPath(name + ".clz").name
                if library.casefold() not in archived:
                    missing.setdefault(library.casefold(), library)
            if key.endswith(".usp") and (header := archived.get(key[:-4] + ".ush")):
                listed = {name.casefold() for name in header_user_libraries(header.data)}
                needed, _ = _source_dependencies(item.data, lookup, series=series)
                for name in needed:
                    if name.casefold() not in listed:
                        raise ValueError(f"{header.name} omits {PureWindowsPath(name).name}. Recompile {item.name} "
                                         "in SIMPL+ and re-adopt the job.")
        pending, visited = [self.source], set()
        while pending:
            item = pending.pop()
            if item.name.casefold() in visited:
                continue
            visited.add(item.name.casefold())
            if item.name.casefold().endswith(".ush"):
                for listed in header_user_libraries(item.data):
                    library = PureWindowsPath(listed).name
                    if library != listed or library.casefold() not in archived:
                        libraries.setdefault(library.casefold(), f"{library} (listed by {item.name})")
                continue
            for required, follow in _user_module_files(item.data):
                if required.casefold() not in archived:
                    missing.setdefault(required.casefold(), required)
                if follow.casefold() in archived:
                    pending.append(archived[follow.casefold()])

        def named(found):
            return ", ".join(sorted(found.values(), key=str.casefold))

        problems = []
        if missing:
            problems.append(f"The project is missing {named(missing)}. Restore the files beside the program and re-adopt it.")
        if libraries:
            problems.append(f"Missing SIMPL+ libraries include {named(libraries)}. Restore them beside the program "
                            "or in the configured SIMPL+ user directory and re-adopt the job.")
        if problems:
            raise ValueError(" ".join(problems))

    def on_save(self, name: str, data: bytes, when: datetime, prefs: Preferences, writer: str | None,
                *, save_as: str | None = None, integrity: IntegrityGate | None = None, splus_series: int | None = None,
                cache: ArchiveCache | None = None):
        updated = self.for_save(name, data, when)
        previous = next(i for i in [self.source, *self.dependencies, *self.available] if i.name.casefold() == name.casefold())
        target = filename(save_as) if save_as else name
        if PureWindowsPath(target).suffix.casefold() != PureWindowsPath(name).suffix.casefold():
            raise ValueError("save destination changes the document type")
        if save_as:
            updated = replace(updated, source=replace(updated.source, name=target), previous=[], existing=None)
        stem = PureWindowsPath(target).stem
        companions = [] if save_as else [replace(previous, name=stem + ".sm2")]
        create_archive = prefs.archive_on_save if name.casefold().endswith(".smw") else prefs.archive_umc_on_save
        if create_archive:
            archive = project_archive(target, writer or "", updated.items(data, prefs, {}, when, splus_series=splus_series), when,
                                      compiled=False, manifest_attributes=self.new_attributes, integrity=integrity,
                                      cache=cache)
            updated.existing = ArchiveFile(stem + "_archive.zip", archive, when, self.new_attributes)
            companions.append(updated.existing)
        return updated, companions

    def items(self, source: bytes, prefs: Preferences, updates: dict[str, bytes], when: datetime,
              *, compiled: bool = False, modified: dict[str, float] | None = None,
              splus_series: int | None = None) -> list[ArchiveFile]:
        top = replace(self.source, data=source)
        stem = PureWindowsPath(top.name).stem
        previous = {x.name.casefold(): x for x in self.previous}
        if compiled:
            previous.pop((stem + ".bin").casefold(), None)
        for name, data in updates.items():
            stamp = datetime.fromtimestamp(modified[name]) if modified and name in modified else when
            previous[name.casefold()] = ArchiveFile(name, data, stamp, self.new_attributes)
        fixed = [previous[(stem + ext).casefold()] for ext in FIXED if (stem + ext).casefold() in previous]
        xml = [x for x in previous.values() if x.name.casefold().endswith(".xml")]
        cross = previous.get((stem + "_CrosspointList.txt").casefold())
        return [top, *fixed, *xml, *([cross] if cross and prefs.archive_crosspoint_file else []),
                *with_headers(self.dependencies, splus_series, when, self.new_attributes)]


def installation_ini(program: Path, specified: Path | None) -> Path | None:
    if specified:
        return specified
    return folder_index(program.parent).get("smpwin.ini")


def adoption_installation(program, specified, store_root, tables):
    from .setup import RECEIPT, installation_path, selected_installation

    ini = installation_ini(program, Path(specified) if specified else None)
    if specified or not (Path(store_root) / RECEIPT).is_file():
        return ini, None
    receipt = selected_installation(store_root)
    if receipt["tables"] != "@".join(tables):
        return ini, None
    ide = installation_path(store_root, receipt, receipt.get("ide"))
    installed = folder_index(ide.parent) if ide.parent.is_dir() else {}
    return ini or installed.get("smpwin.ini"), installed


@dataclass(frozen=True)
class InstalledIde:
    path: Path
    writer_version: str
    source_environment: str
    sha256: str


def installed_ide(installed: dict[str, Path]) -> InstalledIde | None:
    from simplwin_toolchain.pe_version import PeVersionError, resource_strings

    candidates = [p for name, p in installed.items() if name.endswith(".exe")]
    if len(candidates) > 64 or sum(p.stat().st_size for p in candidates) > 256 * 1024 * 1024:
        raise ValueError("IDE version-resource inventory exceeds its bound")
    result = None
    for path in candidates:
        if path.is_symlink() or not path.is_file():
            raise ValueError("installed application must be a regular file")
        image = read_bounded(path, maximum=64 * 1024 * 1024)
        try:
            products = set(resource_strings(image, "ProductName"))
        except PeVersionError:
            continue
        if "SIMPL Windows" not in products:
            continue
        if (products != {"SIMPL Windows"} or set(resource_strings(image, "CompanyName")) != {"Crestron Electronics, Inc."}
                or set(resource_strings(image, "FileDescription")) != {"SIMPL Windows Application"}):
            raise ValueError("ambiguous installed SIMPL Windows application identity")
        if result:
            raise ValueError("ambiguous installed SIMPL Windows application")
        versions = {}
        for name in ("FileVersion", "ProductVersion"):
            values = set(resource_strings(image, name))
            if len(values) != 1 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", version := values.pop()):
                raise ValueError(f"installed SIMPL Windows {name} is missing, malformed or ambiguous")
            versions[name] = version
        result = InstalledIde(path, versions["FileVersion"], versions["ProductVersion"], sha256(image).hexdigest())
    return result


def listing_formats(installed: dict[str, Path], *, required: bool = True) -> dict[str, str]:
    from simpl_compiler.table_route.crosspoints import FORMATS, installed_formats

    converter = installed.get("cmcvtbin.dll")
    formats = {}
    if converter is not None:
        if converter.is_symlink() or not converter.is_file():
            raise ValueError("installed converter must be a regular file")
        formats = installed_formats(read_bounded(converter, maximum=64 * 1024 * 1024))
    if required and formats.keys() != FORMATS.keys():
        reason = "cmcvtbin.dll is missing" if converter is None else f"{converter} lacks recognized formats"
        raise ValueError(f"crosspoint listing formats unavailable: {reason}. Restore the installation used by simplwin setup "
                         "or pass --smpwin-ini beside its cmcvtbin.dll.")
    return formats


def capture(program: Path, modules: list[Path], graphics: list[Path], drivers: list[tuple[Path, int]],
            *, ini: Path | None = None, source: Path | None = None, project_files: frozenset[Path] = frozenset(),
            associated_help=(), installed: dict[str, Path] | None = None, require_formats: bool = False,
            original_source_path: str | None = None) -> ArchiveInputs:
    adjacent = folder_index(program.parent)
    stem = program.stem.casefold()
    names = {stem + ext for ext in FIXED} | {stem + "_crosspointlist.txt"}
    remaining = 256 * 1024 * 1024
    count = 0
    folders = {}

    def load(path: Path, *, data=None, **properties):
        nonlocal remaining, count
        if count >= 4096 or (data is None and path.stat().st_size > remaining):
            raise ValueError("project archive inputs exceed the supported limit")
        item = disk_item(path, data=data, **properties)
        if item.scope == 2:
            folders[item.name.casefold()] = path.parent
        count += 1
        remaining -= len(item.data)
        if remaining < 0:
            raise ValueError("project archive inputs exceed the supported limit")
        return item

    # The IDE's XML wildcard starts with the drive letter, not the program stem.
    drive = PureWindowsPath(original_source_path or program).drive or "C:"
    xml = sorted(key for key in adjacent if key.startswith(drive[0].casefold()) and key.endswith(".xml"))
    previous = [load(adjacent[key]) for key in [*sorted(names & adjacent.keys()), *xml]]
    existing = adjacent.get(stem + "_archive.zip")
    top = load(program)
    active = read_bounded(source, maximum=64 * 1024 * 1024) if source and source != program else top.data
    def select(content):
        return dependencies(content, modules, graphics, drivers, program.parent, project_files=project_files,
                            associated_help=associated_help, load=load)

    result = ArchiveInputs(top, previous, select(top.data), load(existing) if existing else None)
    if active != top.data:
        known = {item.name.casefold() for item in result.dependencies}
        result.available = [item for item in select(active) if item.name.casefold() not in known]
    if folders:
        order = cmp_to_key(ide_list_order)
        paths = sorted({program.parent, *folders.values()}, key=lambda path: order(str(PureWindowsPath(path))))
        middle = paths.index(program.parent)
        positions = {folder: i - middle for i, folder in enumerate(paths)}
        for members in (result.dependencies, result.available):
            for index, item in enumerate(members):
                if item.scope == 2:
                    members[index] = replace(item, folder_order=positions[folders[item.name.casefold()]])
    from .splus_outputs import _windows_directory

    result.user_directories = {p.name.casefold(): directory for p in modules if p.suffix.casefold() == ".umc"
                               and p.parent != program.parent and p not in project_files and (directory := _windows_directory(p.parent))}
    if installed is None:
        installed = folder_index(ini.parent) if ini else {}
    result.crosspoint_formats = listing_formats(installed, required=require_formats)
    if ide := installed_ide(installed):
        result.writer_version = ide.writer_version
        result.source_environment = ide.source_environment
        result.executable_sha256 = ide.sha256
    result.new_attributes |= getattr(program.parent.stat(), "st_file_attributes", 0) & 0x2000
    try:
        result.new_attributes |= int(os.getxattr(program.parent, "user.DOSATTRIB").rstrip(b"\0"), 16) & 0x2000
    except (AttributeError, OSError):
        pass
    return result


def inventory_bytes(inputs: ArchiveInputs) -> bytes:
    buffer = BytesIO()
    entries = [inputs.source, *inputs.previous, *inputs.dependencies, *inputs.available, *([inputs.existing] if inputs.existing else [])]
    if len(entries) > 4096 or sum(len(x.data) for x in entries) > 256 * 1024 * 1024:
        raise ValueError("project archive inputs exceed the supported limit")
    with zipfile.ZipFile(buffer, "w", allowZip64=False) as archive:
        records = []
        for index, item in enumerate(entries):
            records.append([item.name, item.modified.isoformat(), item.attributes, item.scope, item.module, item.in_manifest])
            if item.folder_order:
                records[-1].append(item.folder_order)
            archive.writestr(zipfile.ZipInfo(str(index)), item.data)
        header = [len(inputs.previous), bool(inputs.existing), records, inputs.writer_version, inputs.source_environment,
                  inputs.executable_sha256, inputs.new_attributes, len(inputs.available), inputs.crosspoint_formats, inputs.user_directories]
        archive.writestr(zipfile.ZipInfo("inventory.json"), canonical_json(header))
    return buffer.getvalue()


def read_inventory(data: bytes) -> ArchiveInputs:
    with zipfile.ZipFile(BytesIO(data)) as archive:
        members = archive.infolist()
        if (len(members) > 4097 or sum(i.file_size for i in members) > 260 * 1024 * 1024
                or any(i.compress_type != zipfile.ZIP_STORED for i in members)):
            raise ValueError("invalid locked archive inventory")
        n, existing, records, writer, environment, digest, attr, *tail = json.loads(archive.read("inventory.json"))
        if len(tail) not in {0, 1, 3}:
            raise ValueError("invalid locked archive inventory fields")
        extra = tail[0] if tail else 0
        formats, directories = tail[1:] if len(tail) == 3 else ({}, {})
        if (type(n) is not int or type(existing) is not bool or not isinstance(records, list)
                or type(attr) is not int or not 0 <= attr <= 0xffff
                or type(extra) is not int or extra < 0
                or not 0 <= n < len(records) - int(existing) - extra
                or archive.namelist() != [*(str(i) for i in range(len(records))), "inventory.json"]):
            raise ValueError("invalid locked archive inventory records")
        items = []
        for index, record in enumerate(records):
            if not isinstance(record, list) or len(record) not in (6, 7):
                raise ValueError("invalid locked archive file record")
            name, modified, attributes, scope, module, listed, *position = record
            folder_order = position[0] if position else 0
            if type(folder_order) is not int or abs(folder_order) > 4096 or (folder_order and scope != 2):
                raise ValueError("invalid locked archive folder position")
            if (not isinstance(modified, str) or type(attributes) is not int or not 0 <= attributes <= 0xffff
                    or type(scope) is not int or scope not in {1, 2} or not isinstance(module, str) or type(listed) is not bool):
                raise ValueError("invalid locked archive file metadata")
            items.append(ArchiveFile(filename(name), archive.read(str(index)), datetime.fromisoformat(modified), attributes,
                                     scope, manifest_value(module) if module else "", listed, folder_order))
    old = items.pop() if existing else None
    if (writer, environment, digest) != (None, None, None) and (
            not all(isinstance(v, str) for v in (writer, environment, digest))
            or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", writer) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", environment)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise ValueError("invalid locked SIMPL Windows installation identity")
    boundary = len(items) - extra
    from simpl_compiler.table_route.crosspoints import FORMATS

    if not isinstance(formats, dict) or any(
        k not in FORMATS or not isinstance(v, str) or sha256(v.encode("ascii")).hexdigest() != FORMATS[k][1]
        for k, v in formats.items()
    ):
        raise ValueError("invalid locked converter listing format")
    if not isinstance(directories, dict) or any(
        filename(k) != k.casefold() or not isinstance(v, str) or not PureWindowsPath(v).is_absolute()
        or ".." in PureWindowsPath(v).parts for k, v in directories.items()
    ):
        raise ValueError("invalid locked archive module origins")
    return ArchiveInputs(items[0], items[1:1+n], items[1+n:boundary], old, writer, environment, digest, attr,
                         items[boundary:], formats, directories)
