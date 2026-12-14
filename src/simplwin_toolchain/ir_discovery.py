from __future__ import annotations

from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from typing import Any, Sequence
import zipfile

from smw_parser.parse_smw import RawDocument
from simplwin_fsio import canonical_directory, write_atomic

from .ir_inputs import (
    MAX_ARCHIVE_BYTES,
    MAX_DRIVER_BYTES,
    IrAsset,
    IrAssetLock,
    IrInputError,
    ResolvedIrInputs,
    _fields,
    _flat_name,
    _loose_matches,
    _read,
    derive_ir_expectation,
    read_driver,
)

MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_ROOTS = 32
MAX_ASSETS = 1024


def select_ir_files(
    source: bytes,
    *,
    stock_archive_path: str | Path | None = None,
    stock_search_roots: Sequence[str | Path] = (),
    user_search_roots: Sequence[str | Path] = (),
    project_search_roots: Sequence[str | Path] = (),
    library=None,
    profile_sha256: str | None = None,
    archive_members: dict | None = None,
    stock_archive_sha256: str | None = None,
) -> tuple[IrAssetLock, dict[str, bytes], dict]:
    """Resolve case-insensitively within explicit, nonrecursive input folders."""
    if not isinstance(source, bytes) or not 0 < len(source) <= MAX_SOURCE_BYTES:
        raise IrInputError("IR source is empty or exceeds the byte limit")
    roots = {
        "stock": stock_search_roots,
        "user": user_search_roots,
        "project": project_search_roots,
    }
    for paths in roots.values():
        if (
            not isinstance(paths, (list, tuple)) or len(paths) > MAX_ROOTS
            or any(not isinstance(path, (str, Path)) for path in paths)
        ):
            raise IrInputError("IR inputs require at most 32 explicit roots per origin")
    try:
        resolved_roots = {origin: [Path(root).expanduser().resolve(strict=True) for root in paths]
                          for origin, paths in roots.items()}
        observations = {"roots": {origin: [{"given": str(root), "resolved": str(real)}
                                           for root, real in zip(roots[origin], directories)]
                                  for origin, directories in resolved_roots.items()}, "assets": {}}
        roots = resolved_roots
        document = RawDocument.parse_bytes(source)
        declarations: dict[str, tuple[str, str]] = {}
        for block in document.of_type("Db"):
            if not any(value.casefold().strip('"').endswith(".ir") for value in block.get_all("DrF")):
                continue
            fields = _fields(block)
            name, whc = _flat_name(fields.get("DrF")), fields.get("Whc")
            if whc not in {"1", "2", "4"}:
                raise IrInputError(f"IR driver has an unsupported source origin: {name}")
            key = name.casefold()
            previous = declarations.get(key)
            if previous is not None and previous[1] != whc:
                raise IrInputError(f"IR driver is declared with conflicting origins: {name}")
            declarations.setdefault(key, (name, whc))
            if len(declarations) > MAX_ASSETS:
                raise IrInputError("IR source exceeds the driver limit")
        if not declarations:
            raise IrInputError("source contains no canonical IR driver declarations")

        selected: dict[str, bytes] = {}
        assets: list[IrAsset] = []
        archive_bytes = archive_digest = None
        with ExitStack() as stack:
            archive = None
            if stock_archive_path is not None:
                encoded = _read(Path(stock_archive_path), MAX_ARCHIVE_BYTES)
                archive_bytes, archive_digest = len(encoded), sha256(encoded).hexdigest()
                if stock_archive_sha256 and archive_digest != stock_archive_sha256:
                    raise IrInputError("stock archive differs from the machine profile", code="VL-IR-INPUT-DRIFT")
                archive = stack.enter_context(zipfile.ZipFile(BytesIO(encoded)))
                if len(archive.infolist()) > 20000:
                    raise IrInputError("stock archive has too many entries")
            for key, (name, whc) in sorted(declarations.items()):
                declared = {"1": "stock", "2": "user", "4": "project"}[whc]
                origin = declared
                notices = []
                matches = [i for i in archive.infolist() if i.filename.casefold() == key] if whc == "1" and archive else []
                installed = library.driver(name) if whc == "1" and library else None
                if matches:
                    if len(matches) != 1:
                        raise IrInputError(f"ambiguous selected stock archive member: {name}", code="VL-IR-INPUT-AMBIGUOUS")
                    info = matches[0]
                    if (not 0 < info.file_size <= MAX_DRIVER_BYTES or info.flag_bits & 1 or info.is_dir()
                            or (info.external_attr >> 16) & 0o170000 == 0o120000):
                        raise IrInputError(f"stock IR member is unsafe, encrypted or oversized: {name}")
                    blob = archive.read(info)
                    location, where = "stock-member", f"{stock_archive_path}!{info.filename}"
                elif installed and archive is None:
                    blob = library.bytes(installed)
                    location = "stock-member" if "archive_member" in installed.metadata else "stock-loose"
                    where = installed.logical_path
                else:
                    allowed = ("stock",) if whc == "1" else (declared, "user" if whc == "4" else "project")
                    choices = []
                    for candidate in allowed:
                        files = _loose_matches(name, roots[candidate])
                        if archive_members:
                            imported = [path for path in files if path in archive_members]
                            if imported:
                                files = imported
                        if len(files) > 1:
                            raise IrInputError(f"ambiguous {candidate} copies of {name}: {files}", code="VL-IR-INPUT-AMBIGUOUS")
                        if files:
                            choices.append((candidate, files[0], _read(files[0], MAX_DRIVER_BYTES)))
                    if not choices:
                        searched = [str(p) for candidate in allowed for p in roots[candidate]]
                        raise IrInputError(f"{name} was absent from {', '.join(allowed)}: {searched}",
                                           code="VL-IR-INPUT-NOT-FOUND")
                    origin, path, blob = choices[0]
                    where = str(path)
                    location = {"stock": "stock-loose", "project": "project", "user": "user-db"}[origin]
                    if len(choices) > 1:
                        if choices[1][2] != blob:
                            raise IrInputError(f"{name}: different copies at {where} and {choices[1][1]}",
                                               code="VL-IR-INPUT-AMBIGUOUS")
                        notices.append({"code": "IR-DRIVER-DUPLICATE", "other": str(choices[1][1])})
                    if origin != declared:
                        notices.append({"code": "IR-DRIVER-ORIGIN-FLIPPED", "from": declared, "to": origin})
                    if archive_members and path in archive_members:
                        location, where = "archive-member", archive_members[path]
                if not blob:
                    raise IrInputError(f"IR driver is empty: {name}", code="VL-IR-INPUT-EMPTY")
                selected[name] = blob
                if sum(len(item) for item in selected.values()) > MAX_ARCHIVE_BYTES:
                    raise IrInputError("selected IR drivers exceed the total byte limit")
                try:
                    driver = read_driver(blob)
                except IrInputError as exc:
                    raise IrInputError(f"{name}: {exc}", code=exc.code) from exc
                exact_stock = installed is not None and installed.sha256 == sha256(blob).hexdigest()
                match = installed if exact_stock else (library.command_match(driver) if library else None)
                verification = {"tier": "V2", "basis": match.logical_path} if match else {
                    "tier": "unverified", "basis": "no pinned command-content match"}
                cids = sorted({block.get("CID") for block in document.of_type("Db") if
                               (block.get("DrF") or "").casefold() == key and block.get("CID")})
                declarations_for_file = [b for b in document.of_type("Db") if (b.get("DrF") or "").casefold() == key]
                if installed and all(b.get("CID") for b in declarations_for_file):
                    authority = library.control_ids(name, installed)
                    if authority is not None:
                        if not set(cids) <= set(authority):
                            raise IrInputError(f"{name}: declared CID differs from its official control entry",
                                               code="IR-CATALOG-CID-MISMATCH")
                        if exact_stock and location == "stock-member" and "archive_member" in installed.metadata:
                            verification = {"tier": "V1", "basis": installed.logical_path}
                provenance = {"declared_origin": declared, "effective_origin": origin, "location": location,
                              "snapshot": library.identity if library else None, "content_sha256": driver.content_digest,
                              "catalog": {"cids": cids, "filename": Path(match.logical_path).name if match else None},
                              "verification": verification}
                assets.append(IrAsset(name, origin, len(blob), sha256(blob).hexdigest(), provenance))
                observations["assets"][key] = {"source": where, "findings": notices + [
                    {"code": "IR-DRIVER-VENDOR-TOLERATED", "detail": message} for message in driver.findings]}

        lock = IrAssetLock.from_dict(IrAssetLock(
            sha256(source).hexdigest(), tuple(assets), archive_bytes, archive_digest, profile_sha256 or sha256(b"{}").hexdigest()
        ).to_dict())
        return lock, selected, observations
    except IrInputError:
        raise
    except (OSError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
        raise IrInputError(f"cannot discover exact IR inputs: {exc}") from exc


def discover_ir_inputs(source: bytes, *, acceptance=None, reference=None, **options) -> ResolvedIrInputs:
    from .ir_verification import verify_selection

    lock, selected, observations = select_ir_files(source, **options)
    expectation = derive_ir_expectation(source, lock, selected)
    resolved = ResolvedIrInputs(lock, tuple(selected.items()), expectation, observations)
    return verify_selection(source, resolved, acceptance=acceptance, reference=reference)


def prepare_ir_lock(
    source_path: str | Path, output_path: str | Path, **options: Any
) -> dict[str, Any]:
    resolved = discover_ir_inputs(_read(Path(source_path), MAX_SOURCE_BYTES), **options)
    return write_ir_lock(resolved, output_path)


def write_ir_lock(resolved: ResolvedIrInputs, output_path: str | Path) -> dict[str, Any]:
    destination = Path(output_path).expanduser().absolute()
    try:
        destination = canonical_directory(destination.parent) / destination.name
    except (OSError, RuntimeError) as exc:
        raise IrInputError("IR lock output needs an existing non-symlink parent") from exc
    payload = (json.dumps(resolved.lock.to_dict(), indent=2, sort_keys=True) + "\n").encode()
    try:
        write_atomic(destination, payload, expect_new=True)
    except OSError as exc:
        raise IrInputError(f"cannot publish IR lock as a new file: {exc}") from exc
    return {
        "schema_version": "simplwin.ir-input-preparation/v1",
        "success": True,
        "lock_path": str(destination),
        "lock_sha256": resolved.lock.digest,
        "file_sha256": sha256(payload).hexdigest(),
        "source_sha256": resolved.lock.source_sha256,
        "assets": len(resolved.lock.assets),
        "expected_commands": len(resolved.expectation.commands),
        "origins": {
            origin: sum(asset.origin == origin for asset in resolved.lock.assets)
            for origin in ("stock", "user", "project")
        },
        "claims": {"compiled": False, "routing_verified": False},
    }
