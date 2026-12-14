#!/usr/bin/env python3
"""Generate deterministic SPDX and SLSA release evidence without signing it."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from release.evidence import ReleaseEvidenceError, generate_evidence  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_root")
    parser.add_argument("wheel")
    parser.add_argument("output_dir")
    parser.add_argument("--source-mode", choices=("git", "export"), required=True)
    parser.add_argument("--source-revision")
    parser.add_argument("--comparison-wheel")
    args = parser.parse_args(argv)
    try:
        receipt = generate_evidence(
            args.source_root,
            args.wheel,
            args.output_dir,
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
