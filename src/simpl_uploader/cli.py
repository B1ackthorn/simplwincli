from __future__ import annotations

from typing import Sequence

from .transaction_cli import main as transaction_main


def main(argv: Sequence[str] | None = None) -> int:
    return transaction_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
