#!/usr/bin/env python3
"""Reconstruct and verify deterministic SPDX and SLSA release evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from release.evidence import ReleaseEvidenceError, verify_evidence  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_root")
    parser.add_argument("wheel")
    parser.add_argument("spdx")
    parser.add_argument("provenance")
    parser.add_argument("--source-mode", choices=("git", "export"), required=True)
    parser.add_argument("--source-revision")
    parser.add_argument("--comparison-wheel")
    args = parser.parse_args(argv)
    try:
        receipt = verify_evidence(
            args.source_root,
            args.wheel,
            args.spdx,
            args.provenance,
            source_mode=args.source_mode,
            source_revision=args.source_revision,
            comparison_wheel=args.comparison_wheel,
        )
    except ReleaseEvidenceError as exc:
        parser.error(str(exc))
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
