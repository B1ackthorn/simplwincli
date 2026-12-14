from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import tempfile
import zipfile

from simpl_compiler.table_route.blocks import blocks_from_bytes
from smw_parser.bounded_io import read_bounded
from .ide_archive import check_archive_panels, filename, manifest_value, remote_definitions, unlisted_panels

INPUTS = {".smw", ".umc", ".usp", ".ush", ".usl", ".clz", ".ir", ".sgd", ".sgd_", ".sgd2", ".pdf"}
COPY_DESTINATIONS = {
    ".ir": ("CopyIR", "user-db"), ".umc": ("CopyUMC", "user-modules"),
    **dict.fromkeys((".usp", ".ush", ".usl", ".clz"), ("CopyUSP", "user-simplplus")),
}
MAX_ARCHIVE = 256 * 1024 * 1024


def parse_manifest(raw):
    rows = []
    fields = None
    for line in raw.decode("cp1252").splitlines():
        line = line.strip()
        if not line:
            continue
        if line == "[BEGIN]" and fields is None:
            fields = {}
        elif line == "[END]" and fields:
            rows.append(fields)
            fields = None
        elif fields is not None and "=" in line:
            key, value = line.split("=", 1)
            if key in fields:
                raise ValueError(f"archive manifest repeats {key}")
            fields[key] = value
        else:
            raise ValueError("invalid archive manifest block")
    if (fields is not None or not rows or rows[0].get("Sgntr") != "ArchiveManifest"
            or rows[0].get("ObjTp") != "FSgntr" or rows[0].get("IsProgram") != "1"):
        raise ValueError("archive manifest must declare IsProgram=1")
    top = filename(rows[0].get("TopLevelProgram"))
    items = {}
    associations = {}
    for row in rows[1:]:
        name = filename(row.get("File")).casefold()
        if row.get("ObjTp") != "ArchiveItem" or row.get("Scope") not in ("1", "2"):
            raise ValueError(f"unsupported archive item or Scope: {name}")
        scope = int(row["Scope"])
        if items.setdefault(name, scope) != scope:
            raise ValueError(f"archive member has conflicting scopes: {name}")
        if row.get("Module"):
            module = manifest_value(row["Module"])
            owners = associations.setdefault(name, [])
            if module not in owners:
                owners.append(module)
    return top, items, associations


@dataclass
class ImportedArchive:
    source: Path
    overlay: Path
    locations: dict
    report: dict
    original: bytes

    def user_roots(self, roots):
        return [self.overlay, *roots] if self.overlay.is_dir() else list(roots)

    def associated_help(self):
        paths = {name.casefold(): path for path, name in self.locations.items()}
        return [(owner, paths[item["file"].casefold()]) for item in self.report["members"]
                if item["file"].casefold().endswith(".pdf") for owner in item.get("modules", ())]


def _archive_directory(bundle, entrypoint):
    infos = bundle.infolist()
    if len(infos) > 4096 or sum(info.file_size for info in infos) > MAX_ARCHIVE:
        raise ValueError("project archive exceeds the entry or expanded byte limit")
    index = {}
    for info in infos:
        key = filename(info.filename).casefold()
        if (key in index or info.flag_bits & 1 or info.is_dir() or info.orig_filename != info.filename
                or (info.external_attr >> 16) & 0o170000 not in (0, 0o100000)
                or info.file_size > 64 * 1024 * 1024):
            raise ValueError(f"duplicate, encrypted, oversized or non-regular archive member: {info.filename}")
        index[key] = info
    manifests = [i for key, i in index.items() if key.endswith("_manifest.arcv")]
    if len(manifests) == 1 and manifests[0].file_size <= 1024 * 1024:
        top, scopes, associations = parse_manifest(bundle.read(manifests[0]))
        if entrypoint and top.casefold() != entrypoint.casefold():
            raise ValueError("entrypoint conflicts with archive manifest")
    elif not manifests and entrypoint:
        top, scopes, associations = filename(entrypoint), {}, {}
    else:
        raise ValueError("archive needs one program manifest or an explicit --entrypoint for a legacy archive")
    if top.casefold() not in index or Path(top).suffix.casefold() != ".smw":
        raise ValueError(f"archive lacks its top-level .smw: {top}")
    for key in scopes.keys() - index.keys():
        if key != Path(top).with_suffix(".lpz").name.casefold():
            raise ValueError(f"archive lacks the member its manifest names: {key}")
    return top, scopes, associations, index, bool(manifests)


def archived_program(blob: bytes, entrypoint: str) -> bytes:
    if len(blob) > MAX_ARCHIVE:
        raise ValueError("project archive exceeds the byte limit")
    try:
        with zipfile.ZipFile(BytesIO(blob)) as bundle:
            top, _, _, index, _ = _archive_directory(bundle, entrypoint)
            source = bundle.read(index[top.casefold()])
            check_archive_panels(source, index)
            return source
    except (RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
        raise ValueError(f"invalid project archive: {exc}") from exc


@contextmanager
def import_archive(path, settings, *, entrypoint=None):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("project archive must be a regular file")
    blob = read_bounded(path, maximum=MAX_ARCHIVE)
    with tempfile.TemporaryDirectory(prefix="simplwin-import-") as temp:
        # Discovery matches members by resolved path, and macOS hands out its temp folder through a symlink.
        temp = Path(temp).resolve()
        project, user = temp / "program", temp / "user-db"
        project.mkdir()
        locations = {}
        members = []
        try:
            with zipfile.ZipFile(BytesIO(blob)) as bundle:
                top, scopes, associations, index, manifests = _archive_directory(bundle, entrypoint)
                blocks = blocks_from_bytes(bundle.read(index[top.casefold()]))
                definitions = remote_definitions(blocks)
                unlisted = unlisted_panels(blocks) if manifests else set()
                unlisted.update(definitions)
                for key, info in index.items():
                    suffix = Path(key).suffix
                    used = key in definitions or (suffix in INPUTS and (suffix != ".smw" or key == top.casefold()))
                    if manifests and used and key not in scopes and key != top.casefold() and key not in unlisted:
                        if not (suffix == ".usp" and Path(key).with_suffix(".ush").name in scopes):
                            raise ValueError(f"archive input has no manifest scope: {info.filename}")
                    members.append({"file": info.filename, "scope": scopes.get(key), "role": "input" if used else "reference"})
                    if key in associations:
                        members[-1]["modules"] = associations[key]
                    if not used:
                        continue
                    setting, destination = COPY_DESTINATIONS.get(suffix, ("", "program"))
                    root = temp / destination if settings.get(setting, False) else project
                    members[-1]["destination"] = root.name
                    root.mkdir(exist_ok=True)
                    target = root / info.filename
                    target.write_bytes(bundle.read(info))
                    stamp = datetime(*info.date_time).timestamp()
                    os.utime(target, (stamp, stamp))
                    locations[target] = info.filename
                source = project / index[top.casefold()].filename
        except (RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
            raise ValueError(f"invalid project archive: {exc}") from exc
        yield ImportedArchive(source, user, locations, {"sha256": sha256(blob).hexdigest(),
                              "entrypoint": top, "members": members}, blob)
