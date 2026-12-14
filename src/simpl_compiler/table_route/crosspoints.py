from hashlib import sha256
from pathlib import PurePosixPath, PureWindowsPath
import re

from .emit import parse_number

FORMATS = {
    "header": (33, "d01bb7929c011391675b240532834a72980b38baffc873a0f365a0709dd53edc"),
    "note": (70, "86878df8ae077d83790e612117fd0ae6c0130cfe49d3d45a28e2f628cac5522e"),
    "module": (31, "38d980be4e107ae6ff1321a176961f3499a4085d13d3af5db0c2b8fbab61c5df"),
    "empty": (46, "e095a84ef5d73edddc2116bc30d42371663d594bde26d7eab19ba7dc49554e6e"),
}


def installed_formats(image: bytes) -> dict[str, str]:
    result = {}
    for name, (size, digest) in FORMATS.items():
        for match in re.finditer(rb"(?:^|(?<=\x00))([^\x00]{%d})(?=\x00)" % size, image):
            raw = match[1]
            if sha256(raw).hexdigest() == digest:
                result[name] = raw.decode("ascii")
                break
    return result


def listing(instances, library, source: str, formats: dict[str, str], module_folders: dict[str, str]) -> bytes | None:
    groups = {446: {}, 447: {}}
    for item in instances:
        if item.code in {339, 340}:
            raise ValueError("crosspoint replacement before listing is unqualified")
        if item.code not in groups:
            continue
        group = groups[item.code]
        parameter = item.parameter(1)
        value = parse_number(parameter) if parameter else 0
        if value is None or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("unclassified crosspoint ID")
        if not value:
            continue
        if value in group:
            raise ValueError("duplicate crosspoint IDs have unqualified listing order")
        outside, _, path = item.path.rpartition(":")
        if outside:
            module = item.scope.document.path.name
            folder = module_folders.get(module.casefold())
            if folder is None or "module" not in formats:
                raise ValueError("crosspoint module listing lacks its locked origin or format")
            directory = PureWindowsPath(folder) if "\\" in folder else PurePosixPath(folder)
            path = formats["module"] % (path, outside, str(directory / module))
        group[value] = path.encode("cp1252")
    if not any(groups.values()):
        return None
    if not formats.keys() >= {"header", "note"}:
        raise ValueError("crosspoint listing requires the installed converter format")
    columns = []
    for code in groups:
        entry = library.get(code)
        if entry is None or not entry.get("Name") or not entry.get("ParamCue1"):
            raise ValueError("crosspoint listing requires the installed symbol and parameter labels")
        columns.append((entry.get("Name").encode("cp1252"), entry.get("ParamCue1").encode("cp1252")))
    prefix = formats["header"].encode("ascii") % source.encode("cp1252")
    note = formats["note"].encode("ascii") % tuple(label for _, label in columns)
    sections = []
    for (title, label), group in zip(columns, groups.values()):
        heading = title.ljust(100) + label
        rows = [heading, b"=" * len(heading)]
        if not group:
            if "empty" not in formats:
                raise ValueError("empty crosspoint section requires the installed converter format")
            rows.append(formats["empty"].removesuffix("\r\n").encode("ascii"))
        for value, name in sorted(group.items()):
            rows.append(name[:90].ljust(100) + str(value).encode("ascii"))
            rows.extend(name[start:start+90].ljust(100) for start in range(90, len(name), 90))
        sections.append(b"\r\n".join(rows))
    return prefix + note + b"\r\n" + b"\r\n\r\n".join(sections) + b"\r\n\r\n"
