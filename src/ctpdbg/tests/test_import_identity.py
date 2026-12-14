from __future__ import annotations

from pathlib import Path

import ctpdbg


def test_ctpdbg_is_the_flat_module_the_product_imports() -> None:
    assert Path(ctpdbg.__file__).name == "ctpdbg.py"
    assert hasattr(ctpdbg, "CtpClient")
