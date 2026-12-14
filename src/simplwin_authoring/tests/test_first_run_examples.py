from __future__ import annotations

import json
import re
from pathlib import Path

from simplwin_authoring.intent_v2 import InsertModuleIntentOp, _operation_v2_from_dict

ROOT = Path(__file__).resolve().parents[3]
GUIDE = ROOT / "docs" / "FIRST-RUN.md"


def _json_blocks(heading: str) -> list:
    section = GUIDE.read_text(encoding="utf-8").split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    return [json.loads(block) for block in re.findall(r"```json\n(.*?)```", section, flags=re.S)]


def test_the_shipped_example_operations_parse() -> None:
    operations = json.loads((ROOT / "examples" / "and-gate" / "add-or.json").read_text(encoding="utf-8"))

    assert [_operation_v2_from_dict(item).op for item in operations] == ["insert-stock-symbol"]


def test_the_official_module_step_shows_a_valid_selection_request_and_operation() -> None:
    entries, describe, operations = _json_blocks("Insert an official module")

    assert [set(entry) for entry in entries] == [{"library_id", "version", "entry_id"}]
    assert describe == {**entries[0], "action": "describe", "section": "construction"}
    (operation,) = (_operation_v2_from_dict(item) for item in operations)
    assert isinstance(operation, InsertModuleIntentOp)
    assert operation.version == entries[0]["version"]
    assert set(operation.output_cues) == {"OUTPUT_CUE"} and operation.signals[0].signal_id == "result"
