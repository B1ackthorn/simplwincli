"""Create and check an empty processor project using one selected installation."""

from __future__ import annotations

from pathlib import Path
import tempfile

from simpl_compiler.dataset.snapshot import DatasetSnapshot
from simpl_compiler.project_build import compile_locked_project
from simplwin_catalog.shipped_catalogs import shipped_stock_symbol_catalogs
from simplwin_project.adopt import adopt_program_project
from simplwin_project.native_intake import parse_selector
from simplwin_project.setup import selected_installation

from .engine import AuthoringError, _finalize_publish, _fsync_directory, _fsync_staged_tree, _new_output_path
from .program_creation import ProgramDefinitions, create_program


def create_program_project(model: str, output: Path, store: Path, *, installation: Path | None = None) -> dict:
    """Publish a new locked project only after the selected compiler accepts the generated source."""

    destination = _new_output_path(output, "choose a new project folder under an existing directory")
    library = (installation or store).expanduser().resolve()
    for root in (library, store.expanduser().resolve()):
        linked = root.exists() and any(parent.samefile(root) for parent in destination.parents)
        if linked or destination in (root, *root.parents):
            raise AuthoringError("choose a project folder outside the asset store")
    program = destination.name + ".smw"
    if len(program) > 64 or not (program.isascii() and program.isprintable()) or set(program) & set("#?"):
        raise AuthoringError("the project folder name also names the program; use up to 60 printable ASCII characters without # or ?")
    if not isinstance(model, str) or not model.strip() or len(model) > 128:
        raise AuthoringError("supply one processor model of up to 128 characters")
    selected = selected_installation(library)
    tables = parse_selector(selected["tables"], "tables")
    runtime = parse_selector(selected["runtime"], "runtime")
    definitions = ProgramDefinitions.from_snapshot(DatasetSnapshot.open(library, *tables))
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".simplwin-create-") as tmp:
        path = Path(tmp) / program
        source = create_program(definitions, model, path)
        stage = Path(tmp) / "project"
        # On Windows, adoption locks the program's folder as its origin, and this one is temporary.
        adopted = adopt_program_project(
            path, stage, store, library_store=library, tables=tables, runtime=runtime,
            catalogs=shipped_stock_symbol_catalogs(), gates=selected["gates"], record_origin=False,
        )
        if adopted["entrypoint_sha256"] != source.report["source_sha256"]:
            raise AuthoringError("the adopted entrypoint differs from the generated source")
        manifest, lock = "simplwin.project.json", "simplwin.lock.json"
        compile_locked_project(stage / manifest, stage / lock, store)
        _fsync_staged_tree(stage)
        _finalize_publish(stage, destination)
    _fsync_directory(destination.parent)
    return {
        "schema_version": "simplwin.new-program/v1", "project_id": adopted["project_id"],
        "manifest": str(destination / manifest), "lock": str(destination / lock),
        "program": str(destination / adopted["entrypoint"]), "lock_sha256": adopted["lock_sha256"],
        "native_build_checked": True, **source.report,
    }
