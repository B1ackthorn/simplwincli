from __future__ import annotations

import json

import pytest

from simplwin_home import cli
from simplwin_home.ui_definition import (
    UiDefinitionError, Vocabulary, lint_ui_definition, load_vocabulary,
)

VALID = """<?xml version="1.0" encoding="UTF-8" ?>
<uidefinition xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
              xsi:noNamespaceSchemaLocation="https://example.invalid/schema.xsd">
  <version ver="3.0"/>
  <tile icon="#icSpa" status="{status}" navigation="show:Main" showinhomepage="#false" showinroompage="#true"/>
  <layouts>
    <layout id="Main" isdefaultlayout="#true" title="^mainTitle">
      <controls>
        <subheader id="Header" label="^header"/>
        <toggle id="Power" label="^power" value="{powerOn}" secondarylabel="{powerStatus}"/>
        <controlgroup visible="{showGroup}">
          <textdisplay id="Line" title="^header" line1label="{line}"/>
          <radialgauge id="Gauge" label="^header" radialvalue="{level}" line1label="{line}" gaugefillcolor="#Blue"/>
        </controlgroup>
        <buttongroup>
          <button id="Open" label="^power" action="command:open" navigation="showalert:Confirm"/>
          <button id="More" label="^header" navigation="show:Detail" navigationparameters="{line}"/>
        </buttongroup>
        <keypad id="Keys" buttonpressaction="command:key" functionbutton1enabled="#true" functionbutton2enabled="{hasDash}"/>
      </controls>
    </layout>
    <layout id="Detail" inputparameters="$line" title="^mainTitle">
      <controls><button id="Back" label="^header" navigation="back"/></controls>
    </layout>
  </layouts>
  <alerts>
    <confirmation id="Confirm" messagelabel="^header" cancelbuttonlabel="^header"
                  proceedbuttonlabel="^power" proceedaction="command:open"/>
  </alerts>
</uidefinition>
"""
TRANSLATIONS = {"mainTitle": "Main", "header": "Header", "power": "Power"}
VOCABULARY = Vocabulary(frozenset({"icSpa", "icPower"}), frozenset({"Blue", "Red"}), "0" * 64)


def codes(report, severity=None):
    return sorted(
        item["code"] for item in report["findings"] if severity in (None, item["severity"])
    )


def lint(document, **options):
    options.setdefault("translations", TRANSLATIONS)
    options.setdefault("vocabulary", VOCABULARY)
    return lint_ui_definition(document.encode(), **options)


def test_a_complete_current_definition_is_clean():
    report = lint(VALID)
    assert report["success"] is True and report["findings"] == []
    assert report["version"] == "3.0" and report["schema_validation"] == "not-performed"
    assert report["vocabulary"] == {"status": "checked", "source_sha256": "0" * 64, "icons": 2, "colors": 2}


def test_vocabulary_and_translations_are_reported_as_not_checked_when_absent():
    report = lint_ui_definition(VALID.replace("#icSpa", "#icInvented").encode())
    assert report["success"] is True and report["findings"] == []
    assert report["vocabulary"] == {"status": "not-checked"} and report["translations"] == "not-checked"


@pytest.mark.parametrize("change,code,severity", [
    (('#icSpa', '#icInvented'), "UI-ICON-UNKNOWN", "warning"),
    (('#Blue', '#Teal'), "UI-COLOR-UNKNOWN", "warning"),
    (('ver="3.0"', 'ver="1.0"'), "UI-VERSION-OLD", "warning"),
    (('icon="#icSpa" ', ''), "UI-TILE-INCOMPLETE", "warning"),
    (('icon="#icSpa"', 'icon="icSpa"'), "UI-BINDING-INVALID", "error"),
    (('showinroompage="#true"', 'showinroompage="true"'), "UI-BINDING-INVALID", "error"),
    (('action="command:open" ', 'action="open" '), "UI-BINDING-INVALID", "error"),
    (('navigation="show:Detail"', 'navigation="open:Detail"'), "UI-BINDING-INVALID", "error"),
    (('navigation="show:Detail"', 'navigation="show:Absent"'), "UI-NAVIGATION-TARGET", "error"),
    (('navigation="showalert:Confirm"', 'navigation="showalert:Absent"'), "UI-NAVIGATION-TARGET", "error"),
    (('title="^mainTitle">\n      <controls>\n        <subheader', 'title="^missingKey">\n      <controls>\n        <subheader'),
     "UI-TRANSLATION-MISSING", "error"),
    (('id="Line"', 'id="Header"'), "UI-ID-DUPLICATE", "error"),
    (('<subheader id="Header" label="^header"/>', '<subheader id="Header"/>'), "UI-ATTRIBUTE-REQUIRED", "error"),
    (('secondarylabel="{powerStatus}"', 'secondarylabel=""'), "UI-ATTRIBUTE-EMPTY", "error"),
    (('<layout id="Detail" inputparameters="$line"', '<layout id="Detail" isdefaultlayout="#true"'),
     "UI-DEFAULT-LAYOUT", "error"),
    (('<layout id="Main" isdefaultlayout="#true"', '<layout id="Main" isdefaultlayout="#true" inputparameters="$x"'),
     "UI-DEFAULT-LAYOUT-PARAMETERS", "error"),
    (('<textdisplay id="Line" title="^header" line1label="{line}"/>', ''), "UI-GROUP-SIZE", "error"),
    (('<subheader id="Header" label="^header"/>', '<slider id="Header" label="^header"/>'), "UI-CONTROL-UNKNOWN", "error"),
    (('  <alerts>', '  <unused/>\n  <alerts>'), None, None),
    (('proceedaction="command:open"/>', '/>'), "UI-ATTRIBUTE-REQUIRED", "error"),
])
def test_each_defect_is_reported_by_code(change, code, severity):
    assert change[0] in VALID
    report = lint(VALID.replace(*change))
    if code is None:
        assert report["findings"] == []
        return
    assert codes(report) == [code], report["findings"]
    assert report["findings"][0]["severity"] == severity
    assert report["success"] is (severity == "warning")


def test_missing_sections_bom_and_malformed_documents_fail():
    report = lint("<uidefinition><tile showinhomepage='#true' showinroompage='#true'/></uidefinition>")
    assert codes(report, "error") == ["UI-SECTION-MISSING"] * 3
    assert codes(lint_ui_definition(b"\xef\xbb\xbf" + VALID.encode(), translations=TRANSLATIONS)) == ["UI-ENCODING-BOM"]
    assert codes(lint("<uidefinition>")) == ["UI-XML-INVALID"]
    assert codes(lint("<!DOCTYPE x [<!ENTITY a 'b'>]><uidefinition/>")) == ["UI-XML-INVALID"]
    assert codes(lint("<layouts/>")) == ["UI-ROOT"]
    assert codes(lint(VALID.replace("  <layouts>", "  <layouts/>\n  <ignored>").replace("  </layouts>", "  </ignored>"))) == [
        "UI-NAVIGATION-TARGET", "UI-SECTION-MISSING",
    ]


def reference(tmp_path, *, declared=5):
    path = tmp_path / "references" / "icons-and-colors.md"
    path.parent.mkdir()
    path.write_text(
        "## Color Palette\n\n| Name | Syntax |\n|---|---|\n| Blue | `#Blue` |\n| Red | `#Red` |\n\n"
        f"## Icon Library\n\n{declared} icons, referenced as `#iconName`.\n\n"
        "`icSpa` · `icPower` · `icScene1` – `icScene3`\n",
        encoding="utf-8",
    )
    return path


def test_vocabulary_is_read_from_the_owners_reference_and_checks_its_own_count(tmp_path):
    path = reference(tmp_path)
    vocabulary = load_vocabulary(tmp_path)
    assert vocabulary.icons == {"icSpa", "icPower", "icScene1", "icScene2", "icScene3"}
    assert vocabulary.colors == {"Blue", "Red"}
    assert load_vocabulary(path) == vocabulary
    path.write_text(path.read_text().replace("5 icons", "6 icons"))
    with pytest.raises(UiDefinitionError, match="declared vocabulary"):
        load_vocabulary(path)
    with pytest.raises(UiDefinitionError, match="not readable"):
        load_vocabulary(tmp_path / "absent.md")


def test_cli_reports_findings_and_exit_status(tmp_path, capsys):
    reference(tmp_path)
    definition = tmp_path / "UiDefinition.xml"
    translations = tmp_path / "en-US.json"
    translations.write_text(json.dumps(TRANSLATIONS))
    definition.write_text(VALID)
    arguments = ["ui-lint", str(definition), "--translations", str(translations), "--reference", str(tmp_path)]
    assert cli.main(arguments) == 0
    assert json.loads(capsys.readouterr().out)["vocabulary"]["icons"] == 5
    definition.write_text(VALID.replace('icon="#icSpa"', 'icon="icSpa"'))
    assert cli.main(arguments) == 1
    assert json.loads(capsys.readouterr().out)["errors"] == 1
    assert cli.main(["ui-lint", str(tmp_path / "absent.xml")]) == 2
    assert "refused" in capsys.readouterr().err
