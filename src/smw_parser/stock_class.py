"""The compiler dispatches on SmC even when the user edits the symbol's display label."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class StockClass:
    code: int
    labels: tuple[str, ...]

    @property
    def canonical_label(self) -> str:
        return self.labels[0]

    def accepts_label(self, name: str | None) -> bool:
        return (name or "").strip() in self.labels


# The IDE and catalog can spell a label differently, as with Set/Reset Latch.
STOCK_CLASSES: dict[int, StockClass] = {
    1: StockClass(1, ("AND",)),
    3: StockClass(3, ("OR",)),
    4: StockClass(4, ("NOR",)),
    12: StockClass(12, ("Set/Reset Latch", "Set Reset Latch")),
    13: StockClass(13, ("Toggle",)),
    20: StockClass(20, ("Buffer",)),
    28: StockClass(28, ("Truth Table",)),
    99: StockClass(99, ("Button Presser",)),
    205: StockClass(205, ("NOT",)),
}


def stock_class(code: int | None) -> StockClass | None:
    if code is None:
        return None
    return STOCK_CLASSES.get(int(code))


def label_contradiction(code: int | None, name: str | None) -> tuple[str, str] | None:
    """Report conflicting known labels only when the class itself has a verified identity."""

    identity = stock_class(code)
    if identity is None:
        return None
    label = (name or "").strip()
    if not label or identity.accepts_label(label):
        return None
    return (label, identity.canonical_label)
