from __future__ import annotations

from pathlib import Path

SHIPPED_STOCK_SYMBOL_ROOT = Path(__file__).resolve().parent / "data" / "stock-symbols"


def shipped_stock_symbol_catalogs() -> tuple[Path, ...]:
    return tuple(sorted(SHIPPED_STOCK_SYMBOL_ROOT.glob("*/catalog.json")))
