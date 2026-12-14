from __future__ import annotations

import pytest

from smw_parser.lint_smw import RAW_FORMAT_RULES, lint
from smw_parser.parse_smw import RawDocument
from smw_parser.tests.device_tree_fixture import panels_program


@pytest.mark.parametrize("files", [[], [""], ["  "], ["a.sgd", "b.sgd"]])
def test_smart_graphics_requires_one_nonempty_sgd_file(files) -> None:
    doc = RawDocument.parse_bytes(panels_program())
    panel = next(block for block in doc.blocks if block.obj_type == "VTP")
    panel.pairs[:] = [(key, value) for key, value in panel.pairs if key != "SGDFile"]
    panel.pairs.extend(("SGDFile", value) for value in files)
    before = doc.to_bytes()
    findings = [item for item in lint(doc) if item.rule == "vtp.graphics_file_required"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "ERROR"
    assert finding.rule in RAW_FORMAT_RULES
    assert finding.block_index == doc.blocks.index(panel)
    assert "VTP H=1" in finding.message
    assert "Dv H=11" in finding.message
    assert "VTPFile alone" in finding.message
    assert doc.to_bytes() == before


def test_smart_graphics_may_retain_sgd_without_vtp_source() -> None:
    doc = RawDocument.parse_bytes(panels_program())
    for block in doc.blocks:
        if block.obj_type == "VTP":
            block.set("VTPFile", "")
    assert not any(item.rule == "vtp.graphics_file_required" for item in lint(doc))


def test_legacy_vtp_is_not_classified_as_smart_graphics() -> None:
    doc = RawDocument.parse_bytes(panels_program())
    for block in doc.blocks:
        if block.obj_type == "VTP":
            block.pairs[:] = [
                (key, value) for key, value in block.pairs if key not in {"GuiExtType", "SGDFile"}
            ]
    assert not any(item.rule == "vtp.graphics_file_required" for item in lint(doc))
