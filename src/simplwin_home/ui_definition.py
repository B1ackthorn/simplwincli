"""Check icon names and layout rules that the Crestron Home UI XML schema leaves unconstrained."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from pathlib import Path
from typing import Any, Mapping
import xml.etree.ElementTree as ET

from smw_parser.bounded_io import BoundedReadError, read_bounded

__all__ = [
    "REPORT_SCHEMA",
    "CURRENT_VERSION",
    "UiDefinitionError",
    "Vocabulary",
    "load_vocabulary",
    "lint_ui_definition",
]

REPORT_SCHEMA = "simplwin.home-ui-definition-report/v1"
CURRENT_VERSION = (3, 0)
MAX_DEFINITION_BYTES = 1_048_576
MAX_REFERENCE_BYTES = 1_048_576
MAX_FINDINGS = 200

_REQUIRED: dict[str, tuple[str, ...]] = {
    "subheader": ("id", "label"),
    "checkbox": ("id", "label", "value"),
    "toggle": ("id", "label", "value"),
    "toggleslider": ("id", "label", "togglevalue", "slidervalue"),
    "segmentedslider": ("id", "label", "value"),
    "statusandbutton": ("id", "label", "buttonlabel", "buttonaction"),
    "statusandnavigation": ("id", "label"),
    "raiselowerwithtext": ("id", "label", "value", "valueformat"),
    "controlgroup": (),
    "buttongroup": (),
    "button": ("id",),
    "selectorbutton": ("id", "label", "value"),
    "listbutton": ("id", "label", "source", "itemlabel"),
    "radialgauge": ("id", "label", "radialvalue", "line1label"),
    "dpad": ("id",),
    "keypad": ("id", "buttonpressaction", "functionbutton1enabled", "functionbutton2enabled"),
    "thermostat": (
        "id", "title", "heatmodeenabled", "coolmodeenabled", "automodeenabled", "temperatureunits",
    ),
    "textentry": ("id", "label", "value"),
    "textdisplay": ("id", "title"),
}
_ALERTS: dict[str, tuple[str, ...]] = {
    "confirmation": ("id", "messagelabel", "cancelbuttonlabel", "proceedbuttonlabel", "proceedaction"),
    "actionselector": ("id", "title"),
}
_ICON_ATTRIBUTES = frozenset({"icon", "secondaryicon", "statusicon", "toplefticon", "modeicon"})
_COLOR_ATTRIBUTES = frozenset({"gaugefillcolor"})
_BOOLEAN_LITERALS = frozenset({
    "isdefaultlayout", "showinhomepage", "showinroompage", "obscureinput", "numericinputonly",
})
_BOOLEAN_OR_BOUND = frozenset({
    "functionbutton1enabled", "functionbutton2enabled", "heatmodeenabled", "coolmodeenabled",
    "automodeenabled",
})
_ACTION_ATTRIBUTES = frozenset({
    "action", "buttonaction", "proceedaction", "buttonpressaction", "buttondpadup",
    "buttondpaddown", "buttondpadleft", "buttondpadright", "buttondpadcenter",
})

_BOUND = re.compile(r"\$[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)?|\{[A-Za-z0-9.]*\}")
_LITERAL = re.compile(r"#\w+(?:\.\w+)*")
_TRANSLATION = re.compile(r"\^([A-Za-z0-9_.-]{1,128})")
_COMMAND = re.compile(r"command:\w+[\w./,]*")
_NAVIGATION = re.compile(r"back|show:([A-Za-z0-9.]+)|showalert:([A-Za-z0-9.]+)")
_ICON_NAME = re.compile(r"`(ic[A-Za-z0-9]+)`")
_ICON_RANGE = re.compile(r"`(ic[A-Za-z]+?)(\d+)`\s*[–-]\s*`(ic[A-Za-z]+?)(\d+)`")
_COLOR_NAME = re.compile(r"\|\s*`#([A-Z][A-Za-z]+)`\s*\|")
_DECLARED_ICONS = re.compile(r"(\d+) icons\b")


class UiDefinitionError(ValueError):
    """The vocabulary reference could not be used."""


@dataclass(frozen=True)
class Vocabulary:
    icons: frozenset[str]
    colors: frozenset[str]
    source_sha256: str

    def report(self) -> dict[str, Any]:
        return {
            "status": "checked", "source_sha256": self.source_sha256,
            "icons": len(self.icons), "colors": len(self.colors),
        }


def load_vocabulary(path: str | Path) -> Vocabulary:
    candidate = Path(path)
    if candidate.is_dir():
        for relative in ("icons-and-colors.md", "references/icons-and-colors.md"):
            if (candidate / relative).is_file():
                candidate = candidate / relative
                break
    try:
        data = read_bounded(candidate, maximum=MAX_REFERENCE_BYTES)
        text = data.decode("utf-8")
    except (OSError, BoundedReadError, UnicodeDecodeError) as exc:
        raise UiDefinitionError(f"icon reference is not readable: {type(exc).__name__}") from None
    icons = set(_ICON_NAME.findall(text))
    for first, low, last, high in _ICON_RANGE.findall(text):
        if first == last and int(low) <= int(high) <= int(low) + 256:
            icons.update(f"{first}{index}" for index in range(int(low), int(high) + 1))
    colors = set(_COLOR_NAME.findall(text))
    declared = _DECLARED_ICONS.search(text)
    if not icons or not colors or (declared and int(declared.group(1)) != len(icons)):
        raise UiDefinitionError("icon reference does not parse to its own declared vocabulary")
    return Vocabulary(frozenset(icons), frozenset(colors), sha256(data).hexdigest())


def _version(value: str | None) -> tuple[int, int] | None:
    match = re.fullmatch(r"(\d{1,3})\.(\d{1,3})", value or "")
    return (int(match.group(1)), int(match.group(2))) if match else None


class _Lint:
    def __init__(self, translations: Mapping[str, Any] | None, vocabulary: Vocabulary | None) -> None:
        self.translations = translations
        self.vocabulary = vocabulary
        self.findings: list[dict[str, str]] = []
        self.navigation: list[tuple[str, str, str]] = []

    def add(self, code: str, severity: str, where: str, detail: str, attribute: str = "") -> None:
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append({
                "code": code, "severity": severity, "element": where,
                "attribute": attribute, "detail": detail,
            })

    def binding(self, where: str, name: str, value: str) -> None:
        if value == "":
            self.add("UI-ATTRIBUTE-EMPTY", "error", where, "an empty attribute fails validation", name)
            return
        translation = _TRANSLATION.match(value)
        if translation is not None and self.translations is not None:
            key = translation.group(1)
            if not isinstance(self.translations.get(key), str) or not self.translations[key]:
                self.add("UI-TRANSLATION-MISSING", "error", where,
                         f"translation key {key} is not defined; the raw key would be shown", name)
        if name == "navigation":
            match = _NAVIGATION.fullmatch(value)
            if match is None:
                self.add("UI-BINDING-INVALID", "error", where,
                         "navigation is back, show:<layout> or showalert:<alert>", name)
            elif value != "back":
                self.navigation.append((where, "layout" if match.group(1) else "alert",
                                        match.group(1) or match.group(2)))
        elif name in _ACTION_ATTRIBUTES:
            if _COMMAND.fullmatch(value) is None:
                self.add("UI-BINDING-INVALID", "error", where, "an action is command:<name>", name)
        elif name in _BOOLEAN_LITERALS:
            if value not in ("#true", "#false"):
                self.add("UI-BINDING-INVALID", "error", where, "this attribute is #true or #false", name)
        elif name in _BOOLEAN_OR_BOUND:
            if value not in ("#true", "#false") and _BOUND.fullmatch(value) is None:
                self.add("UI-BINDING-INVALID", "error", where,
                         "this attribute is #true, #false, {property} or $variable", name)
        elif name in _ICON_ATTRIBUTES or name in _COLOR_ATTRIBUTES:
            kind = "icon" if name in _ICON_ATTRIBUTES else "colour"
            if _BOUND.fullmatch(value) is not None:
                return
            if _LITERAL.fullmatch(value) is None:
                self.add("UI-BINDING-INVALID", "error", where,
                         f"a literal {kind} is written #Name; otherwise bind {{property}} or $variable", name)
            elif self.vocabulary is not None:
                known = self.vocabulary.icons if kind == "icon" else self.vocabulary.colors
                if value[1:] not in known:
                    self.add(
                        f"UI-{kind.upper().replace('COLOUR', 'COLOR')}-UNKNOWN", "warning", where,
                        f"{value[1:]} is not in the published {kind} vocabulary"
                        + ("; an unknown icon renders blank" if kind == "icon" else ""),
                        name,
                    )


def _local(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _where(element: ET.Element) -> str:
    identifier = element.get("id")
    return f"{_local(element)}#{identifier}" if identifier else _local(element)


def lint_ui_definition(
    data: bytes, *, translations: Mapping[str, Any] | None = None,
    vocabulary: Vocabulary | None = None,
) -> dict[str, Any]:
    lint = _Lint(translations, vocabulary)
    report: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA, "sha256": sha256(data).hexdigest(), "version": None,
        "vocabulary": vocabulary.report() if vocabulary else {"status": "not-checked"},
        "translations": "checked" if translations is not None else "not-checked",
        "schema_validation": "not-performed",
    }

    def finish() -> dict[str, Any]:
        errors = sum(1 for item in lint.findings if item["severity"] == "error")
        report.update(
            success=errors == 0, errors=errors, warnings=len(lint.findings) - errors,
            findings=lint.findings, findings_truncated=len(lint.findings) >= MAX_FINDINGS,
        )
        return report

    if len(data) > MAX_DEFINITION_BYTES:
        lint.add("UI-XML-INVALID", "error", "document", "the definition exceeds its size bound")
        return finish()
    if data.startswith(b"\xef\xbb\xbf"):
        lint.add("UI-ENCODING-BOM", "error", "document", "the file must be UTF-8 without a byte-order mark")
        data = data[3:]
    try:
        if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
            raise ET.ParseError("document type declarations are not accepted")
        root = ET.fromstring(data)
    except ET.ParseError:
        lint.add("UI-XML-INVALID", "error", "document", "the definition is not well-formed XML")
        return finish()
    if _local(root) != "uidefinition":
        lint.add("UI-ROOT", "error", _local(root), "the root element must be uidefinition")
        return finish()

    sections = {_local(child): child for child in root}
    for name in ("version", "tile", "layouts", "alerts"):
        if name not in sections:
            lint.add("UI-SECTION-MISSING", "error", "uidefinition", f"the {name} element is required")
    declared = _version(sections["version"].get("ver")) if "version" in sections else None
    if declared is not None:
        report["version"] = ".".join(map(str, declared))
        if declared < CURRENT_VERSION:
            lint.add(
                "UI-VERSION-OLD", "warning", "version",
                f"declares {report['version']}; the current definition version is "
                f"{'.'.join(map(str, CURRENT_VERSION))}, and controls or attributes introduced "
                "later may not render",
                "ver",
            )
    elif "version" in sections:
        lint.add("UI-BINDING-INVALID", "error", "version", "ver is <major>.<minor>", "ver")

    identifiers: dict[str, str] = {}

    def register(element: ET.Element) -> None:
        identifier = element.get("id")
        if identifier:
            if identifier in identifiers:
                lint.add("UI-ID-DUPLICATE", "error", _where(element),
                         f"id {identifier} is also used by {identifiers[identifier]}", "id")
            identifiers[identifier] = _where(element)

    def attributes(element: ET.Element, required: tuple[str, ...] = ()) -> None:
        where = _where(element)
        for name in required:
            if element.get(name) is None:
                lint.add("UI-ATTRIBUTE-REQUIRED", "error", where, f"{name} is required", name)
        for name, value in element.attrib.items():
            if not name.startswith("{"):
                lint.binding(where, name, value)

    tile = sections.get("tile")
    if tile is not None:
        attributes(tile, ("showinhomepage", "showinroompage"))
        absent = [name for name in ("status",) if tile.get(name) is None]
        if tile.get("icon") is None and tile.get("alticontext") is None:
            absent.append("icon or alticontext")
        if absent:
            lint.add("UI-TILE-INCOMPLETE", "warning", "tile",
                     "the published reference lists " + " and ".join(absent)
                     + " as required, though the schema accepts the tile without it")
        if tile.get("navigation") is None and tile.get("action") is None:
            lint.add("UI-TILE-TAP", "warning", "tile", "the tile has neither navigation nor action")

    def controls(parent: ET.Element) -> None:
        for control in parent:
            name = _local(control)
            if name not in _REQUIRED:
                lint.add("UI-CONTROL-UNKNOWN", "error", _where(control), f"{name} is not a known control")
                continue
            register(control)
            attributes(control, _REQUIRED[name])
            if name == "controlgroup":
                if len(control) < 2:
                    lint.add("UI-GROUP-SIZE", "error", _where(control), "a control group holds at least two controls")
                controls(control)
            elif name == "buttongroup":
                members = [_local(child) for child in control]
                if not 1 <= len(members) <= 5 or set(members) - {"button", "selectorbutton"}:
                    lint.add("UI-GROUP-SIZE", "error", _where(control),
                             "a button group holds one to five button or selectorbutton elements")
                controls(control)

    layouts = [child for child in sections.get("layouts", ()) if _local(child) == "layout"]
    defaults = [layout for layout in layouts if layout.get("isdefaultlayout") == "#true"]
    if "layouts" in sections and not layouts:
        lint.add("UI-SECTION-MISSING", "error", "layouts", "at least one layout is required")
    elif "layouts" in sections and len(defaults) != 1:
        lint.add("UI-DEFAULT-LAYOUT", "error", "layouts",
                 f"exactly one layout sets isdefaultlayout=\"#true\"; found {len(defaults)}")
    layout_ids, alert_ids = set(), set()
    for layout in layouts:
        register(layout)
        attributes(layout, ("id",))
        layout_ids.add(layout.get("id"))
        if layout in defaults and layout.get("inputparameters") is not None:
            lint.add("UI-DEFAULT-LAYOUT-PARAMETERS", "error", _where(layout),
                     "the default layout cannot take inputparameters", "inputparameters")
        for child in layout:
            if _local(child) == "controls":
                controls(child)
    for alert in sections.get("alerts", ()):
        name = _local(alert)
        if name not in _ALERTS:
            lint.add("UI-CONTROL-UNKNOWN", "error", _where(alert), f"{name} is not a known alert")
            continue
        register(alert)
        attributes(alert, _ALERTS[name])
        alert_ids.add(alert.get("id"))
        if name == "actionselector" and not len(alert):
            lint.add("UI-GROUP-SIZE", "error", _where(alert), "an action selector holds at least one button")
        for button in alert:
            register(button)
            attributes(button, ("id",))

    for where, kind, target in lint.navigation:
        if target not in (layout_ids if kind == "layout" else alert_ids):
            lint.add("UI-NAVIGATION-TARGET", "error", where, f"no {kind} has id {target}", "navigation")
    return finish()
