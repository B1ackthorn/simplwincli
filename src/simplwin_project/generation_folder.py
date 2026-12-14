"""Resolve the promoted installation across mount points by checking the generation recorded in the folder."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping

from smw_parser.bounded_io import read_bounded

from . import crestron_update

GENERATIONS = "generations"
GENERATION_ID = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,127}")

NO_GENERATION = "no-promoted-generation"
ID_INVALID = "generation-id-invalid"
NOT_MOUNTED = "folder-not-mounted"
UNIDENTIFIED = "folder-unidentified"
IDENTITY_DIFFERS = "folder-identity-differs"


@dataclass(frozen=True)
class Folder:
    root: Path | None
    generation: str | None
    reason: str | None = None


def folder_generation(root: Path) -> str | None:
    path = Path(root) / crestron_update.FOLDER_FILE
    if path.is_symlink() or not path.is_file():
        return None
    try:
        record = json.loads(read_bounded(path, maximum=256 * 1024))
        return crestron_update.generation_id(record["crestron_database"], record["device_database"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def imported_folder(store_root: Path) -> Path | None:
    from .setup import selected_installation

    try:
        receipt = selected_installation(store_root)
        if "generation" in receipt:
            return None
        ide = Path(receipt["ide"])
        if "folder" in receipt:
            folder = Path(receipt["folder"])
        else:
            folder = Path(receipt["registry"]).parent
            if not ide.is_relative_to(folder) or not Path(receipt["table_files"]["symlib"]).is_relative_to(folder):
                return None
        if folder.is_absolute() and folder.is_dir() and ide.is_file():
            return folder.resolve()
    except (KeyError, TypeError, ValueError, OSError):
        pass
    return None


def _candidates(current: Mapping[str, Any], home: str | Path | None) -> list[Path]:
    paths = []
    if isinstance(current.get("folder"), str) and current["folder"]:
        paths.append(Path(current["folder"]))
    if home:
        paths.append(Path(home).expanduser() / GENERATIONS / current["id"])
    return paths


def promoted_folder(store_root: str | Path, *, home: str | Path | None = None,
                    environ: Mapping[str, str] = os.environ) -> Folder:
    """Read now; never raises."""

    current = crestron_update.current_generation(store_root)
    generation = current.get("id") if current else None
    if not generation:
        return Folder(None, None, NO_GENERATION)
    if not isinstance(generation, str) or not GENERATION_ID.fullmatch(generation):
        return Folder(None, None, ID_INVALID)
    reason = NOT_MOUNTED
    for path in _candidates(current, home or environ.get("SIMPLWIN_CRESTRON_HOME")):
        try:
            if path.is_symlink() or not path.is_dir():
                continue
            stated = folder_generation(path)
            if stated == generation:
                return Folder(path.resolve(), generation)
            reason = UNIDENTIFIED if stated is None else IDENTITY_DIFFERS
        except OSError:
            continue
    return Folder(None, generation, reason)
