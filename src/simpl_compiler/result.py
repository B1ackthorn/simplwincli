from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any, Mapping


CLOSURE_SCHEMA = "simpl-compiler.document-closure/v1"
IR_SELECTION_SCHEMA = "simpl-compiler.ir-selection/v1"


class UnsupportedProgram(ValueError):
    def __init__(self, report: Mapping[str, Any]) -> None:
        self.report = dict(report)
        summary = self.report.get("finding_counts", {})
        super().__init__(f"program is outside the verified native subset: {summary}")


@dataclass(frozen=True)
class CompileResult:
    source_path: Path
    artifacts: Mapping[str, bytes]
    report: Mapping[str, Any]
    file_times: Mapping[str, float] = field(default_factory=dict)

    def restore_file_time(self, directory: Path, name: str) -> None:
        if name in self.file_times:
            stamp = self.file_times[name]
            os.utime(directory / name, (stamp, stamp))


def write_result(result: CompileResult, output_dir: str | Path) -> Path:
    """Publish a result into a new directory without overwriting user files."""

    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=False)
    try:
        for name, content in result.artifacts.items():
            (destination / name).write_bytes(content)
            result.restore_file_time(destination, name)
        (destination / "compile-result.json").write_text(
            json.dumps(result.report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8", newline="\n",
        )
    except Exception:
        for child in destination.iterdir():
            if child.is_file() and not child.is_symlink():
                child.unlink()
        destination.rmdir()
        raise
    return destination
