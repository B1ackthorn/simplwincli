from __future__ import annotations

import json
from pathlib import Path

from simplwin_authoring.contracts import EditPlanV20
from smw_parser.device_tree import _require_free_slot, ethernet_card, ethernet_devices
from smw_parser.parse_smw import RawDocument

EXAMPLE = Path(__file__).resolve().parents[3] / "examples" / "ethernet-room"


def _operations(name: str) -> list[dict]:
    return json.loads((EXAMPLE / name).read_text(encoding="utf-8"))


def test_the_example_processor_has_one_ethernet_card_with_the_ip_ids_free() -> None:
    document = RawDocument.parse_bytes((EXAMPLE / "EthernetRoom.smw").read_bytes())

    card = ethernet_card(document)

    assert card.symbol.get("Nm") == "CP4N Ethernet Devices"
    assert ethernet_devices(document) == []
    (insert,), (move, _readdress) = _operations("add-peer.json"), _operations("move-peer.json")
    for ip_id in (insert["ip_id"], move["new_ip_id"]):
        _require_free_slot(card, ip_id)


def test_the_shipped_operations_are_ones_the_edit_contract_accepts() -> None:
    operations = _operations("add-peer.json") + _operations("move-peer.json")

    parsed = [EditPlanV20.OPERATIONS[item["op"]].from_dict(item) for item in operations]

    assert [item.to_dict() for item in parsed] == operations
