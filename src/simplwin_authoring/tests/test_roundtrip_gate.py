from copy import deepcopy

import pytest

from simplwin_authoring import AuthoringError, EditOutcome
from simplwin_authoring import engine
from simplwin_authoring.device_tree import publish_device_tree_outcome
from smw_parser.parse_smw import Program
from smw_parser.roundtrip_lint import lint_roundtrip
from smw_parser.tests.test_roundtrip_lint import program


def outcome(source):
    return EditOutcome(source, {"mode": "planned", "publication": {"performed": False}})


@pytest.mark.parametrize("publish", [
    lambda path, source: engine._publish_new_file(path, source, smw=True),
    lambda path, source: publish_device_tree_outcome(outcome(source), path),
])
def test_publication_rechecks_bytes_and_leaves_no_output_on_refusal(tmp_path, publish):
    doc = program()
    doc.blocks[-1].set("FutureField", "1")
    output = tmp_path / "candidate.smw"
    before = sorted(tmp_path.iterdir())
    with pytest.raises(AuthoringError, match="roundtrip.unknown_key"):
        publish(output, doc.to_bytes())
    assert not output.exists()
    assert sorted(tmp_path.iterdir()) == before


def test_apply_rechecks_a_planned_outcome(monkeypatch, tmp_path):
    doc = program()
    doc.blocks[-1].set("H", "4")
    monkeypatch.setattr(engine, "plan_edit", lambda *a, **k: outcome(doc.to_bytes()))
    with pytest.raises(AuthoringError, match="roundtrip.duplicate_handle"):
        engine.apply_edit("manifest", "lock", "store", {}, tmp_path / "candidate.smw")
    assert not list(tmp_path.iterdir())


def test_staged_bundles_refuse_before_creating_source_directories(tmp_path):
    with pytest.raises(AuthoringError, match="roundtrip.framing"):
        engine._write_staged(tmp_path, ("Programs", "Test.smw"), b"invalid")
    assert not list(tmp_path.iterdir())


def test_prepared_documents_are_checked_before_build():
    doc = program()
    next(doc.of_type("Sm")).set("SmC", "not-a-class")
    before = deepcopy(doc.blocks[5].pairs)
    with pytest.raises(AuthoringError, match="roundtrip.value_form"):
        engine._validate_editable_document(doc, Program.from_raw(doc))
    assert doc.blocks[5].pairs == before


def test_published_program_passes_the_independent_lint(tmp_path):
    payload = program().to_bytes()
    result = publish_device_tree_outcome(outcome(payload), tmp_path / "candidate.smw")
    assert result.report["publication"]["performed"] is True
    assert (tmp_path / "candidate.smw").read_bytes() == payload
    assert not lint_roundtrip(result.source_bytes)


def test_reporting_does_not_treat_json_as_a_program(tmp_path):
    engine._publish_new_file(tmp_path / "report.json", b"{}")
    assert (tmp_path / "report.json").read_bytes() == b"{}"
