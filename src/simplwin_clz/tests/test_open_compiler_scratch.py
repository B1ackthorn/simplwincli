from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

import pytest

from simplwin_clz import open_compiler


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_the_default_scratch_ignores_a_directory_planted_under_the_shared_name(tmp_path: Path, monkeypatch) -> None:
    planted = tmp_path / "simplwin-open-compiler"
    planted.mkdir()
    planted.chmod(0o777)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    scratch = open_compiler._new_scratch(None)

    assert scratch.parent == tmp_path and list(planted.iterdir()) == []
    assert stat.S_IMODE(scratch.stat().st_mode) == 0o700


def test_a_named_scratch_root_is_still_used(tmp_path: Path) -> None:
    scratch = open_compiler._new_scratch(tmp_path / "scratch")

    assert scratch.parent == tmp_path / "scratch"
