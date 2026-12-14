"""Release exports and images stamp the source commit here; checkouts derive it from Git; other installs report none."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

STAMPED_SOURCE_SHA: str | None = None

STAMP_LINE = "STAMPED_SOURCE_SHA: str | None = None"
_SHA = re.compile(r"[0-9a-f]{40}")


def stamp_text(text: str, sha: str) -> str:
    if not _SHA.fullmatch(sha):
        raise ValueError("source sha must be a full lowercase 40-hex commit")
    lines = text.splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if line.rstrip("\r\n") == STAMP_LINE]
    if len(hits) != 1:
        raise ValueError("release module stamp line must occur exactly once")
    lines[hits[0]] = f'STAMPED_SOURCE_SHA: str | None = "{sha}"\n'
    return "".join(lines)


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout.strip()


def source_identity() -> dict[str, Any]:
    if STAMPED_SOURCE_SHA:
        return {"source_sha": STAMPED_SOURCE_SHA, "origin": "release-stamp", "dirty": False}
    root = Path(__file__).resolve().parents[1]
    try:
        # An installed copy inside someone else's checkout must not report that checkout.
        _git(root, "ls-files", "--error-unmatch", f"simplwin_controller/{Path(__file__).name}")
        sha = _git(root, "rev-parse", "HEAD")
        dirty = bool(_git(root, "status", "--porcelain", "--untracked-files=no"))
    except (OSError, subprocess.SubprocessError):
        return {"source_sha": None, "origin": "unknown", "dirty": None}
    return {"source_sha": sha, "origin": "git-checkout", "dirty": dirty}
