"""Product-root discovery."""

from __future__ import annotations

import os
from pathlib import Path

from .errors import ControllerError


def discover_repo_root(explicit: str | Path | None = None) -> Path:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(Path(explicit))
    configured = os.environ.get("SIMPLWIN_REPO_ROOT")
    if configured:
        candidates.append(Path(configured))
    candidates.extend(Path(__file__).resolve().parents)
    for candidate in candidates:
        root = candidate.expanduser().resolve()
        if (root / "src" / "simplwin_controller").is_dir():
            root = root / "src"
        if (root / "simplwin_controller" / "data" / "product_registry.json").is_file():
            return root
    raise ControllerError(
        "cannot locate the native product registry; set SIMPLWIN_REPO_ROOT"
    )
