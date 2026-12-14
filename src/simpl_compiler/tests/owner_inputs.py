"""Read optional test inputs from the JSON file selected by SIMPLWIN_TEST_INPUTS."""

from __future__ import annotations

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ABSENT = ROOT / "owner-test-input-absent"


def owner_input(role: str, suffix: str = "") -> Path:
    index = (
        os.environ.get("SIMPLWIN_TEST_INPUTS")
        or os.environ.get("SIMPLWIN_OWNER_TEST_INPUTS")
        or ROOT / "config" / "owner-test-inputs.json"
    )
    try:
        roles = json.loads(Path(index).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ABSENT
    value = roles.get(role) if isinstance(roles, dict) else None
    if not isinstance(value, str) or not value:
        return ABSENT
    path = Path(value + suffix)
    return path if path.is_absolute() else ROOT / path
