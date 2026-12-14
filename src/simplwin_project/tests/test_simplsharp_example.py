from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_project import ProjectManifest

EXAMPLE = Path(__file__).resolve().parents[3] / "examples" / "simplsharp"


@pytest.mark.parametrize(("project", "source"), [("lib", "src/ExampleMath.cs"), ("prog", "src/ControlSystem.cs")])
def test_each_example_project_names_its_source_and_the_guide_snapshot(project: str, source: str) -> None:
    manifest = ProjectManifest.load(EXAMPLE / project / "simplwin.project.json")

    assert manifest.project_type == "simplsharp" and list(manifest.entrypoints) == [source]
    assert (EXAMPLE / project / source).is_file()
    assert manifest.to_dict()["asset_snapshots"] == [
        {"role": "sdk", "snapshot_id": "example/simplsharp", "version": "1.0"}]


def test_the_program_example_leaves_its_snapshots_to_the_inputs_command() -> None:
    manifest = ProjectManifest.load(EXAMPLE / "pro" / "simplwin.project.json")

    assert manifest.project_type == "simplsharp" and list(manifest.entrypoints) == ["src/ExamplePro.cs"]
    assert (EXAMPLE / "pro" / "src" / "ExamplePro.cs").is_file()
    assert manifest.to_dict()["asset_snapshots"] == []
