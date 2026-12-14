from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(
    "domain",
    [
        "assets",
        "project",
        "catalog",
        "author",
        "build",
        "deploy",
        "home",
        "capability",
    ],
)
def test_product_cli_domain_imports_in_a_fresh_process(domain: str) -> None:
    completed = subprocess.run(
        [sys.executable, str(ROOT / "src/simplwin_cli.py"), domain, "--help"],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,  # Allow cold imports on a contended runner.
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert "usage:" in completed.stdout
