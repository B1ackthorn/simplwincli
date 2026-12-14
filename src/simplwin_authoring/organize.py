"""Preview a folder layout and publish a separately locked working copy."""

from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import tempfile

from simplwin_assets import AssetStore, canonical_json
from simplwin_project import load_locked_project
from smw_parser.bounded_io import read_bounded
from smw_parser.parse_smw import Program, RawDocument

from .engine import (
    AuthoringError, _finalize_publish, _fsync_directory, _fsync_staged_tree,
    _new_output_path, _validate_editable_document, _write_staged,
)
from .logic_folders import list_logic, organize_logic

_MAX_LAYOUT_BYTES = 256 * 1024
_MANIFEST = "simplwin.project.json"
_LOCK = "simplwin.lock.json"


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuthoringError("duplicate layout field")
        result[key] = value
    return result


def read_layout(path: Path) -> dict:
    data = read_bounded(path, maximum=_MAX_LAYOUT_BYTES)
    try:
        layout = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_fields)
    except RecursionError as exc:
        raise AuthoringError("layout is nested too deeply") from exc
    if not isinstance(layout, dict):
        raise AuthoringError("layout must be a JSON object")
    return layout


def _load(manifest, lock, store):
    context = load_locked_project(
        manifest, lock, store, manifest.parent,
        allowed_project_types={"smw", "mixed"}, source_suffixes={".smw"},
    )
    if len(context.manifest.entrypoints) != 1:
        raise AuthoringError("organize requires a single .smw entrypoint")
    return context


def _checked(data: bytes, entrypoint: str) -> RawDocument:
    document = RawDocument.parse_bytes(data, label=entrypoint)
    if document.to_bytes() != data:
        raise AuthoringError("organization requires lossless source bytes")
    _validate_editable_document(document, Program.from_raw(document, path=entrypoint))
    return document


def _projection(doc, root, original, labels):
    """Remove only new folder boundaries, retaining original order, parents and non-layout data."""
    symbols = {b.get_int("H"): b for b in doc.of_type("Sm")}
    order = []
    seen = set()
    stack = [(root, None, None)]
    while stack:
        handle, parent, owner = stack.pop()
        block = symbols.get(handle)
        if block is None or handle in seen or (parent is not None and block.get_int("PrH") != parent):
            raise AuthoringError("inconsistent Logic child list")
        seen.add(handle)
        if handle in original:
            order.append((handle, owner))
            owner = handle
        elif block.get("SmC") != "156" or block.get("Nm") != "SUBSYSTEM":
            raise AuthoringError("only subsystems can be inserted")
        if block.get("SmC") == "156":
            children = [int(v) for k, v in block.pairs if re.fullmatch(r"C[0-9]+", k)]
            if len(children) != int(block.get("mC", "0")):
                raise AuthoringError("inconsistent Logic child count")
            stack.extend((child, handle, owner) for child in reversed(children))
    if symbols.keys() - original - seen:
        raise AuthoringError("new subsystem outside Logic")

    records = []
    for block in doc.blocks:
        handle = block.get_int("H") if block.obj_type == "Sm" else None
        if handle not in seen:
            records.append(block.pairs)
        elif handle in original:
            folder = block.get("SmC") == "156"
            records.append([
                (k, v) for k, v in block.pairs
                if k != "PrH" and not (k == "Cmn1" and handle in labels)
                and not (folder and (k == "mC" or re.fullmatch(r"C[0-9]+", k)))
            ])
    return order, records


def _publish(output, context, store, entrypoint, data, digest):
    destination = _new_output_path(output, "organize requires a new project folder under an existing directory")
    if any(parent.samefile(root) for root in (context.project_root, store.root) for parent in destination.parents):
        raise AuthoringError("choose an output outside the source project and asset store")
    updated = replace(context.lock, source_digests={entrypoint: digest})
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".simplwin-organize-") as tmp:
        stage = Path(tmp) / "project"
        _write_staged(stage, (_MANIFEST,), canonical_json(context.manifest.to_dict()))
        _write_staged(stage, (_LOCK,), canonical_json(updated.to_dict()))
        _write_staged(stage, PurePosixPath(entrypoint).parts, data)
        reloaded = _load(stage / _MANIFEST, stage / _LOCK, store)
        if reloaded.lock.sha256 != updated.sha256 or read_bounded(reloaded.sources[entrypoint]) != data:
            raise AuthoringError("staged project differs from the preview")
        _fsync_staged_tree(stage)
        _finalize_publish(stage, destination)
    _fsync_directory(destination.parent)
    return {"manifest": str(destination / _MANIFEST), "lock": str(destination / _LOCK),
            "program": str(destination / entrypoint)}


def organize_program(
    manifest, lock, store, layout: dict | None = None, *, parent_handle: int | None = None,
    offset: int = 0, output=None, plan_sha256: str | None = None,
) -> dict:
    """List a folder, preview a layout, or write the exact preview as a new project."""
    if (output is None) != (plan_sha256 is None):
        raise AuthoringError("output and the preview's plan_sha256 must be supplied together")
    if layout is None:
        if output is not None:
            raise AuthoringError("a layout is required to write a project")
    elif not isinstance(layout, dict) or parent_handle is not None or offset != 0:
        raise AuthoringError("supply a layout object without parent_handle or offset")
    elif len(canonical_json(layout)) > _MAX_LAYOUT_BYTES:
        raise AuthoringError("layout exceeds 256 KiB")

    asset_store = AssetStore(store, read_only=True)
    context = _load(Path(manifest).expanduser().absolute(), lock, asset_store)
    entrypoint, = context.manifest.entrypoints
    source = read_bounded(context.sources[entrypoint])
    digest = sha256(source).hexdigest()
    if digest != context.lock.source_digests[entrypoint]:
        raise AuthoringError("entrypoint changed after validation")
    doc = _checked(source, entrypoint)
    base = {"schema_version": "simplwin.program-organization/v1", "entrypoint": entrypoint, "source_sha256": digest}
    if layout is None:
        return {**base, "mode": "list", **list_logic(doc, parent_handle, offset)}

    changes = organize_logic(doc, layout)
    candidate = doc.to_bytes()
    verified = _checked(candidate, entrypoint)
    before = RawDocument.parse_bytes(source)
    # Compare every field against the original with only the requested // prefixes applied.
    spares = {item["handle"] for item in layout.get("spare_signals", [])}
    if spares:
        for signal in before.of_type("Sg"):
            if signal.get_int("H") in spares:
                signal.set("Nm", "//" + signal.get("Nm"))
    original = {b.get_int("H") for b in before.of_type("Sm")}
    labels = {label["handle"] for label in layout.get("labels", [])}
    args = (changes["logic_root"], original, labels)
    if _projection(before, *args) != _projection(verified, *args):
        raise AuthoringError("organization would change existing logic, wiring or traversal order")
    after = sha256(candidate).hexdigest()
    plan = sha256(canonical_json({"lock": context.lock.sha256, "layout": layout, "candidate": after})).hexdigest()
    report = {
        **base, "mode": "preview", "plan_sha256": plan, "candidate_sha256": after,
        "project_files": [_MANIFEST, _LOCK, entrypoint], "build_required": True, **changes,
    }
    if output is not None:
        if plan_sha256 != plan:
            raise AuthoringError("preview no longer matches the layout or project. Preview again.")
        paths = _publish(output, context, asset_store, entrypoint, candidate, after)
        report.update(mode="applied", **paths)
    return report
