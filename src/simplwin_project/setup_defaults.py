from hashlib import sha256
from pathlib import Path
from stat import S_ISLNK
import sys
import zipfile
import zlib

from simpl_compiler.dataset import snapshot as dataset
from simplwin_artifact.diff import _parse_key_values
from simplwin_toolchain.installed_generation import MAX_REGISTRY_BYTES

from .ide_archive import filename
from .installation import _database_versions, _read
from .runtime_archive import MAX_INCLUDE_BYTES


REGISTRY_KEY = r"SOFTWARE\Crestron Electronics Inc."
REGISTRY_REMEDY = "export databases.reg on the installation PC (see docs/FIRST-RUN.md), then rerun simplwin setup --from FOLDER --registry FILE"
MAX_BOOT_BYTES = 1024 * 1024


def _installed_registry(programming: Path, registry) -> bytes:
    sections = ["Windows Registry Editor Version 5.00", ""]
    for view, prefix in ((registry.KEY_WOW64_32KEY, "SOFTWARE\\WOW6432Node"), (registry.KEY_WOW64_64KEY, "SOFTWARE")):
        observed = []
        for name in ("Crestron Database", "Device Database"):
            key = REGISTRY_KEY + "\\" + name
            try:
                opened = registry.OpenKey(registry.HKEY_LOCAL_MACHINE, key, 0, registry.KEY_READ | view)
            except FileNotFoundError:
                continue
            with opened as handle:
                if name == "Crestron Database":
                    root, kind = registry.QueryValueEx(handle, "CrestronDBPath")
                    if (kind != registry.REG_SZ or not isinstance(root, str) or not Path(root).is_absolute()
                            or not (Path(root) / "Programming").samefile(programming)):
                        raise ValueError("the registry's CrestronDBPath differs from the imported installation")
                version, kind = registry.QueryValueEx(handle, "Version")
                if kind != registry.REG_SZ or not isinstance(version, str):
                    raise ValueError(f"{name} registry Version must be a string")
                dataset.installation_version(version, name)
                sections.extend([f"[HKEY_LOCAL_MACHINE\\{prefix}\\Crestron Electronics Inc.\\{name}]",
                                 f'"Version"="{version}"', ""])
                observed.append(name)
        if len(observed) == 1:
            raise ValueError(f"only {observed[0]} is registered under {prefix}")
    return "\r\n".join(sections).encode("utf-8")


def database_registry(path: Path | None, programming: Path) -> bytes:
    if path is not None:
        return _read(path, MAX_REGISTRY_BYTES)
    if sys.platform == "win32":
        import winreg
        try:
            payload = _installed_registry(programming, winreg)
            _database_versions(payload)
            return payload
        except (OSError, ValueError) as exc:
            raise ValueError(f"{exc}. {REGISTRY_REMEDY}") from exc
    raise ValueError(REGISTRY_REMEDY)


def program_boot(path: Path) -> bytes:
    if path.suffix.casefold() != ".lpz" or path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_INCLUDE_BYTES:
        raise ValueError(f"{path}: expected a bounded, regular .lpz program")
    try:
        with zipfile.ZipFile(path) as archive:
            matches = [entry for entry in archive.infolist() if entry.filename.casefold() == "boot.bt"]
            if len(matches) != 1:
                raise ValueError("expected one root boot.bt")
            entry, = matches
            if (entry.orig_filename.casefold() != "boot.bt" or not 0 < entry.file_size <= MAX_BOOT_BYTES
                    or S_ISLNK(entry.external_attr >> 16)
                    or entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                raise ValueError("expected a bounded, regular boot.bt")
            return archive.read(entry)
    except (ValueError, RuntimeError, zipfile.BadZipFile, zlib.error) as exc:
        raise ValueError(f"{path}: {exc}") from exc


def _snippet_rows(boot: bytes) -> list[list[str]]:
    section = []
    found = active = False
    for line in boot.splitlines():
        if line.startswith(b"[") and line.endswith(b"]"):
            active = line == b"[SNIPPET_INFO]"
            if active and found:
                raise ValueError("boot.bt repeats [SNIPPET_INFO]")
            found |= active
        elif active and line:
            section.append(line)
    values, _ = _parse_key_values(b"\n".join(section))
    count = values.pop("/NumSnippets", None)
    if count != str(len(values)) or set(values) != {f"/SnippetInfo{i}" for i in range(1, len(values) + 1)}:
        raise ValueError("boot.bt requires NumSnippets and consecutive SnippetInfo rows in [SNIPPET_INFO]")
    rows = [values[f"/SnippetInfo{i}"].rsplit(None, 1) for i in range(1, len(values) + 1)]
    dataset.snippet_entries([rows, []])
    for name, _ in rows:
        filename(name)
    return rows


def snippet_selection(programs, symbols, devices):
    if symbols is not None and devices is not None:
        return symbols, devices, {}, {}
    if not programs:
        raise ValueError("supply --program PROGRAM.lpz or both --symbol-snippets and --device-snippets")
    boots = {}
    first = None
    for path in programs:
        path = path.expanduser().absolute()
        boot = program_boot(path)
        try:
            rows = _snippet_rows(boot)
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        if first is None:
            first = path
            agreed = rows
        elif rows != agreed:
            raise ValueError(f"program snippet lists disagree: {first}: {agreed}; {path}: {rows}")
        boots[path] = sha256(boot).hexdigest()

    names = [name.casefold() for name, _ in agreed]
    override = "supply both --symbol-snippets and --device-snippets to override the program"
    if symbols is not None:
        split = len(symbols)
        if names[:split] != [name.casefold() for name in symbols]:
            raise ValueError(f"{first}: --symbol-snippets {symbols} is not the start of boot.bt's list {agreed}; {override}")
    elif devices is not None:
        split = len(names) - len(devices)
        if split < 0 or names[split:] != [name.casefold() for name in devices]:
            raise ValueError(f"{first}: --device-snippets {devices} is not the end of boot.bt's list {agreed}; {override}")
    elif not agreed:
        split = 0
    elif len(agreed) == 2 and agreed[0] == agreed[1] and names[0] == "symlib2.tio":
        # SIMPL lists Symlib2.Tio once for each library without a separator.
        split = 1
    else:
        raise ValueError(f"{first}: boot.bt gives no symbol/device boundary for {agreed}; "
                         "supply --symbol-snippets or --device-snippets in library order")
    expected = {}
    if symbols is None:
        expected[0] = agreed[:split]
        symbols = [name for name, _ in expected[0]]
    if devices is None:
        expected[1] = agreed[split:]
        devices = [name for name, _ in expected[1]]
    return symbols, devices, expected, boots
