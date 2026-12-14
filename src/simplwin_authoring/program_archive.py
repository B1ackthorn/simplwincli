"""Select the locked program's adjacent files or verify a matching native build."""

from __future__ import annotations

import json
import re
from hashlib import sha256
from pathlib import Path, PureWindowsPath

from simpl_compiler.project_build import PROJECT_RESULT_SCHEMA, _table_source_identity
from simplwin_fsio import canonical_directory
from simplwin_project.ide_archive import FIXED, ArchiveFile, disk_item, folder_index

from .engine import AuthoringError

RECEIPT = "compile-result.json"
CROSSPOINT = "_CrosspointList.txt"
# compile_locked_project publishes exactly these beside an IDE program, then its .sm2 save copy and its two archives.
COMPANIONS = (".lpz", ".sig", ".smft", ".dip", ".lpz.hash", CROSSPOINT)
OTHER_OUTPUTS = (".sm2", "_archive.zip", "_compiled.zip")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def archive_companions(context, previous: list[ArchiveFile], *, edited: bool, build_result=None) -> list[ArchiveFile]:
    """A verified build replaces all previously captured build products."""
    # Older locks captured every XML file in the project folder.
    if any(item.name.casefold().endswith(".xml") for item in previous):
        drive = PureWindowsPath(_table_source_identity(context, "")).drive or "C:"
        previous = [i for i in previous if not i.name.casefold().endswith(".xml")
                    or i.name.casefold().startswith(drive[0].casefold())]
    stem = context.source.stem
    products = {(stem + ext).casefold() for ext in (*FIXED, CROSSPOINT)}
    if build_result is None:
        if edited and any(item.name.casefold() in products for item in previous):
            raise AuthoringError("the locked build products predate the edited source. Supply its current build result")
        return previous
    return [*(item for item in previous if item.name.casefold() not in products), *_build_companions(context, build_result)]


def _unique(pairs):
    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("duplicate JSON key")
        found[key] = value
    return found


def _load(path: Path) -> ArchiveFile:
    try:
        return disk_item(path)
    except (OSError, ValueError) as exc:
        raise AuthoringError(f"build output {path.name} is not a readable regular non-symlink file: {exc}") from exc


def _build_companions(context, build_result) -> list[ArchiveFile]:
    receipt = Path(build_result).expanduser().absolute()
    try:
        index = folder_index(canonical_directory(receipt.parent))
    except (OSError, RuntimeError, ValueError) as exc:
        raise AuthoringError("the build folder must be an existing non-symlink directory without case-colliding names") from exc
    if receipt.name != RECEIPT or RECEIPT not in index or index[RECEIPT].name != RECEIPT:
        raise AuthoringError("the build result must be the compile-result.json written with the build")
    data = _load(index[RECEIPT]).data
    try:
        report = json.loads(data, object_pairs_hook=_unique)
        if not isinstance(report, dict):
            raise ValueError("expected an object")
    except (ValueError, RecursionError) as exc:
        raise AuthoringError("the build result is not readable JSON in the expected object format") from exc
    compiler = report.get("compiler")
    if (not isinstance(compiler, dict) or report.get("schema_version") != PROJECT_RESULT_SCHEMA
            or report.get("success") is not True or report.get("operation") != "program.compile.native"
            or report.get("provider") != "cleanroom-native" or compiler.get("output_profile") != "ide-publication"):
        raise AuthoringError("the build result is not a successful native IDE publication")
    lock = context.lock
    source_sha256 = lock.source_digests[context.entrypoint]
    project = {"project_id": lock.project_id, "project_sha256": lock.project_sha256, "lock_sha256": lock.sha256,
               "target_profile": lock.target_profile, "entrypoint": context.entrypoint, "source_sha256": source_sha256}
    if (report.get("project") != project or compiler.get("source") != context.entrypoint
            or compiler.get("source_sha256") != source_sha256):
        raise AuthoringError("the build result is stale or belongs to another project, lock, target or source")
    artifacts = report.get("artifacts")
    graph = report.get("build_graph")
    if not isinstance(artifacts, list) or compiler.get("artifacts") != artifacts or not isinstance(graph, dict) or any(
            not isinstance(a, dict) or a.keys() != {"name", "bytes", "sha256"} or not isinstance(a["name"], str)
            or type(a["bytes"]) is not int or a["bytes"] < 0 or not isinstance(a["sha256"], str)
            or not _DIGEST.fullmatch(a["sha256"]) for a in artifacts):
        raise AuthoringError("the build result artifact list is malformed")
    reported = {a["name"]: a for a in artifacts}
    if (len({name.casefold() for name in reported}) != len(artifacts)
            or graph.get("artifact_verification") != {"algorithm": "sha256",
                                                      "artifacts": {n: a["sha256"] for n, a in reported.items()}}):
        raise AuthoringError("the build result lists its artifacts ambiguously or inconsistently")
    stem = context.source.stem
    companions = [stem + ext for ext in COMPANIONS]
    if not reported.keys() <= {*companions, *(stem + ext for ext in OTHER_OUTPUTS)} or stem + ".lpz" not in reported:
        raise AuthoringError("the build result lists outputs other than this program's IDE publication, or no .lpz")
    found = []
    for name in companions:
        path = index.get(name.casefold())
        if name not in reported:
            if path is not None:
                raise AuthoringError(f"the build folder holds {path.name}, which its build result does not list")
            continue
        if path is None or path.name != name:
            raise AuthoringError(f"the build folder lacks the reported {name}")
        item = _load(path)
        if (len(item.data), sha256(item.data).hexdigest()) != (reported[name]["bytes"], reported[name]["sha256"]):
            raise AuthoringError(f"{name} differs from its build result")
        found.append(item)
    return found
