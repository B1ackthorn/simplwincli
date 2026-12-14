from __future__ import annotations

import os
import tempfile
import zipfile
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PureWindowsPath

from simpl_compiler.dataset.snapshot import ARCHIVE_WRITER_VERSION_KEY
from simpl_compiler.project_build import (
    _archive_inputs, _archive_writer, _compile_preferences, _locked_context, locked_integrity_library, locked_splus_series,
)
from simpl_compiler.table_route import TABLE_SNAPSHOT_ROLE
from simplwin_assets import AssetStore
from simplwin_fsio import publish_new
from simplwin_project.ide_archive import filename, project_archive
from smw_parser.bounded_io import read_bounded
from smw_parser.integrity import IntegrityGate
from smw_parser.parse_smw import RawDocument
from smw_parser.splus_line_endings import is_source_name, with_crlf
from smw_parser.roundtrip_lint import RoundtripError, require_roundtrip

from .engine import (
    AuthoringError, _finalize_publish, _fsync_directory, _new_output_path, _publish_new_file, _require_roundtrip, _write_staged,
)
from .program_archive import archive_companions


def _archive_context(manifest, lock, store, root):
    manifest = Path(manifest).expanduser().absolute()
    asset_store = AssetStore(store, read_only=True)
    context = _locked_context(manifest, Path(lock).expanduser().absolute(), asset_store,
                              Path(root).expanduser().absolute() if root else manifest.parent, offline=False)
    inputs = _archive_inputs(context)
    if inputs and inputs.source.name != context.source.name:
        raise AuthoringError("archive inventory names a different entrypoint")
    return context, asset_store, inputs


def _save_files(manifest, lock, store, root, name, data, *, save_as=None, allow_integrity_errors=False):
    context, asset_store, inputs = _archive_context(manifest, lock, store, root)
    if not inputs:
        return None
    if name is None:
        name = context.source.name
    declared = context.snapshots[TABLE_SNAPSHOT_ROLE].compatibility.get(ARCHIVE_WRITER_VERSION_KEY)
    integrity = None
    preferences = _compile_preferences(context)
    archive_on_save = preferences.archive_on_save if name.casefold().endswith(".smw") else preferences.archive_umc_on_save
    if archive_on_save:
        integrity = IntegrityGate(locked_integrity_library(context, asset_store), allow_integrity_errors=allow_integrity_errors)
    series = locked_splus_series(context, asset_store, data) if archive_on_save and name.casefold().endswith(".smw") else None
    return inputs.on_save(name, data, datetime.now().astimezone(), preferences,
                          _archive_writer(inputs, declared), save_as=save_as, integrity=integrity, splus_series=series)


def _locked_archive(manifest, lock, store, *, manual=False, build_result=None, allow_integrity_errors=False):
    """Return the locked source and its IDE archive. The manual mode follows File > Create Archive."""
    context, asset_store, inputs = _archive_context(manifest, lock, store, None)
    if not inputs or TABLE_SNAPSHOT_ROLE not in context.snapshots:
        raise AuthoringError("export requires a project adopted with its installation")
    source = read_bounded(context.source)
    if sha256(source).hexdigest() != context.lock.source_digests.get(context.entrypoint):
        raise AuthoringError("entrypoint changed during archive export")
    try:
        require_roundtrip(source)
    except RoundtripError as exc:
        # Create Archive copies the original sections without rewriting their order.
        blocked = [f for f in exc.findings if not manual or f.rule != "roundtrip.section_order"]
        if blocked:
            raise AuthoringError(str(RoundtripError(blocked))) from exc
    now = datetime.now().astimezone()
    edited = source != inputs.source.data
    if edited:
        inputs = inputs.for_save(context.source.name, source, now)
    if manual:
        inputs.require_user_files()
        inputs = replace(inputs, previous=archive_companions(context, inputs.previous, edited=edited,
                                                             build_result=build_result))
    declared = context.snapshots[TABLE_SNAPSHOT_ROLE].compatibility.get(ARCHIVE_WRITER_VERSION_KEY)
    archive = project_archive(context.source.name, _archive_writer(inputs, declared) or "",
                              inputs.items(source, _compile_preferences(context), {}, now,
                                           splus_series=locked_splus_series(context, asset_store, source)), now, compiled=False,
                              manual=manual, manifest_attributes=inputs.new_attributes,
                              integrity=IntegrityGate(locked_integrity_library(context, asset_store),
                                                      allow_integrity_errors=allow_integrity_errors))
    return context, source, archive


def export_locked_archive(manifest, lock, store, output):
    """Write the current locked source and its IDE archive members without compiling again."""
    if output.suffix.casefold() != ".zip":
        raise AuthoringError("the source archive destination must end in .zip")
    context, _, archive = _locked_archive(manifest, lock, store)
    written = _publish_new_file(output, archive)
    return {"archive": str(written), "sha256": sha256(archive).hexdigest(), "entrypoint": context.source.name}


def create_program_archive(manifest, lock, store, output, *, build_result=None, allow_integrity_errors=False):
    """Publish the IDE ZIP and a separate recovery copy of the archived source in a new folder.

    allow_integrity_errors admits IDE severity-3 integrity findings only; severity 4 and every other check still refuse.
    """
    output = _new_output_path(output, "the program archive needs a new folder in an existing non-symlink directory")
    context, source, archive = _locked_archive(manifest, lock, store, manual=True, build_result=build_result,
                                               allow_integrity_errors=allow_integrity_errors)
    name = context.source.name
    archive_name, autosave_name = PureWindowsPath(name).stem + ".zip", name + ".ASV"
    with zipfile.ZipFile(BytesIO(archive)) as written:
        members = written.namelist()
        if (any(member.casefold().endswith((".asv", ".sm2", ".zip")) for member in members)
                or written.read(name) != source):
            raise AuthoringError("the archive must contain the exact saved program and exclude backup files and nested archives")
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".simplwin-archive-") as raw:
        stage = Path(raw) / "archive"
        stage.mkdir()
        _write_staged(stage, (archive_name,), archive)
        _write_staged(stage, (autosave_name,), source)
        _fsync_directory(stage)
        _finalize_publish(stage, output)
    _fsync_directory(output.parent)
    return {"archive": str(output / archive_name), "autosave": str(output / autosave_name), "entrypoint": name,
            "sha256": sha256(archive).hexdigest(), "autosave_sha256": sha256(source).hexdigest(), "members": members}


def _write(folder, items):
    for item in items:
        path = folder / filename(item.name)
        with path.open("xb") as stream:
            stream.write(with_crlf(item.data) if is_source_name(item.name) else item.data)
        stamp = item.modified.timestamp()
        os.utime(path, (stamp, stamp))


def save_locked_document(manifest, lock, store, name: str, data: bytes, output: Path, *, allow_integrity_errors: bool = False):
    """Save a working copy and its companions together into a new directory."""
    name = filename(name)
    parsed = RawDocument.parse_bytes(data)
    if parsed.to_bytes() != data:
        raise AuthoringError("save requires lossless document bytes")
    if name.casefold().endswith(".smw"):
        require_roundtrip(parsed)
    else:
        if (not name.casefold().endswith(".umc") or not any(
                b.obj_type == "FSgntr" and b.get("Sgntr") == "UserMacro" for b in parsed.blocks)):
            raise AuthoringError("module save requires lossless SIMPL module source")
    parsed.newline = b"\r\n"
    data = parsed.to_bytes()
    if not data.endswith(b"\r\n"):
        data += b"\r\n"
    saved = _save_files(manifest, lock, store, None, name, data, allow_integrity_errors=allow_integrity_errors)
    if not saved:
        raise AuthoringError("save requires a project adopted with its IDE profile")
    inventory, companions = saved
    output = _new_output_path(output, "save requires a new output in an existing non-symlink parent directory")
    files = {i.name.casefold(): i for i in inventory.dependencies if i.scope == 1}
    for item in [inventory.source, *companions]:
        if item.name.casefold() in files:
            raise AuthoringError("save companions have conflicting filenames")
        files[item.name.casefold()] = item
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".simplwin-save-") as raw:
        stage = Path(raw) / "saved"
        stage.mkdir()
        _write(stage, files.values())
        _finalize_publish(stage, output)
    return {"saved": name, "files": [i.name for i in files.values()]}


def _pin_staged_file(staged: Path, pins: ExitStack) -> os.stat_result:
    """Keep its file ID from being recycled until publication or rollback finishes."""
    if os.name == "nt":
        import _winapi

        share_read_write_delete = 7
        handle = _winapi.CreateFile(str(staged), 0, share_read_write_delete, 0, _winapi.OPEN_EXISTING, 0, 0)
        pins.callback(_winapi.CloseHandle, handle)
        return staged.stat()
    return os.fstat(pins.enter_context(staged.open("rb")).fileno())


def publish_save_as(manifest, lock, store, root, destination, data):
    """Publish a new authoring source and its enabled save archive, preserving any existing files."""
    _require_roundtrip(data)
    target = Path(destination).expanduser().absolute()
    saved = _save_files(manifest, lock, store, root, None, data, save_as=target.name)
    if not saved or not saved[1]:
        return _publish_new_file(target, data, smw=True)
    target = _new_output_path(target, "output requires a new file in an existing non-symlink parent directory")
    inventory, companions = saved
    items = [*companions, inventory.source]
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".simplwin-save-") as raw:
        stage = Path(raw)
        _write(stage, items)
        with ExitStack() as pins:
            published = []
            try:
                for item in items:
                    path = target.parent / item.name
                    staged = stage / item.name
                    identity = _pin_staged_file(staged, pins)
                    publish_new(staged, path)
                    published.append((path, identity))
            except OSError as exc:
                for path, identity in published:
                    try:
                        if os.path.samestat(path.lstat(), identity):
                            path.unlink()
                    except FileNotFoundError:
                        pass
                raise AuthoringError("could not publish new save files without replacement") from exc
    return target
