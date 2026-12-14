import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from smw_parser.device_tree import ethernet_card, ethernet_devices, set_ethernet_ip_id
from smw_parser.parse_smw import RawDocument


EXAMPLE = Path(__file__).resolve().parents[1]

# Panel events drive SIMPL outputs. Processor feedback arrives on SIMPL inputs.
ATTRIBUTES = {
    ("ch5-button", "sendeventonclick"): ("O", "digital"),
    ("ch5-button", "receivestateselected"): ("I", "digital"),
    ("ch5-slider", "sendeventonchange"): ("O", "analog"),
    ("ch5-slider", "receivestatevalue"): ("I", "analog"),
    ("ch5-textinput", "sendeventonchange"): ("O", "serial"),
    ("ch5-textinput", "receivestatevalue"): ("I", "serial"),
}
SIGNALS = {
    "in-use": ("In_Use_Press", "In_Use_Active"),
    "available": ("Available_Press", "Available_Active"),
    "level": ("Light_Level", "Light_Level"),
    "title": ("Session_Title", "Session_Title"),
}


class PanelMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.bindings = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        for attribute, join in attrs:
            if attribute.startswith(("sendevent", "receivestate")):
                direction, kind = ATTRIBUTES[tag, attribute]
                key = (attributes["id"], direction)
                assert key not in self.bindings
                self.bindings[key] = kind, int(join)


def test_panel_joins_match_the_program_and_authoring_recipe():
    markup = PanelMarkup()
    markup.feed((EXAMPLE / "src" / "index.html").read_text())
    assert set(markup.bindings) == {(control, d) for control in SIGNALS for d in ("O", "I")}

    program_dir = EXAMPLE / "program"
    blocks = RawDocument.parse_bytes((program_dir / "Room.smw").read_bytes()).blocks
    (panel,) = (b for b in blocks if b.obj_type == "Sm" and b.get("Nm") == "TSW-1070")
    signals = {b.get("H"): b for b in blocks if b.obj_type == "Sg"}
    (recipe,) = json.loads((program_dir / "add-panel.json").read_bytes())
    for (control, direction), (kind, join) in markup.bindings.items():
        digital = panel.get_int("n1" + direction)
        analog_end = digital + panel.get_int("n2I") if direction == "I" else panel.get_int("mO")
        total = panel.get_int("mI" if direction == "I" else "tO")
        ranges = {"digital": (0, digital), "analog": (digital, analog_end), "serial": (analog_end, total)}
        start, end = ranges[kind]
        assert 1 <= join <= end - start
        pin = f"{direction}{start + join}"
        signal = signals[panel.get(pin)]
        expected = SIGNALS[control][0 if direction == "O" else 1]
        assert signal.get("Nm") == expected
        assert signal.get("SgTp") == {"digital": None, "analog": "2", "serial": "4"}[kind]
        side = "output" if direction == "O" else "input"
        assert recipe[f"{side}s"][pin] == {"signal": expected, "signal_type": kind}
        assert recipe[f"{side}_lists"] == [digital, analog_end - digital, total - analog_end]

    (preset,) = (b for b in blocks if b.obj_type == "Sm" and b.get("SmC") == "32")
    assert signals[preset.get("I1")].get("Nm") == "Recall_Presentation_Level"
    assert preset.get("O1") == panel.get("I3")
    assert preset.get("P1") == "65d"


@pytest.mark.parametrize("destination", ["04", "50", "FE"])
def test_move_studio_panel(destination):
    program = RawDocument.parse_bytes((EXAMPLE / "program" / "Room.smw").read_bytes())
    (panel,) = ethernet_devices(program)
    assert (panel["model"], panel["ip_id"]) == ("TSW-1070", "03")
    card = ethernet_card(program)
    assert [slot.get("Ad") for slot in card.reserved] == ["01,02"]
    assert [ip_id for slot in card.slots for ip_id in slot.get("Ad").split(",")] == [
        f"{address:02X}" for address in range(3, 255)
    ]

    set_ethernet_ip_id(program, "03", destination)
    moved = RawDocument.parse_bytes(program.to_bytes())
    assert ethernet_devices(moved) == [{**panel, "ip_id": destination}]
