from __future__ import annotations

import pytest

import json

from simplwin_authoring.contracts import (
    DEVICE_TREE_EXAMPLES, AuthoringContractError, EditPlanV14, EditPlanV15, EditPlanV16, EditPlanV17, EditPlanV18,
    EditPlanV19, EditPlanV20, describe_key_mismatch,
)
from simplwin_authoring.intent import OPERATION_EXAMPLES, InsertStockSymbolIntentOp
from simplwin_authoring.intent_v2 import ProgramEditIntentV2

_DRAFT = {
    "schema_version": "simplwin.program-edit-intent/v2", "project_id": "adopted/andgate",
    "entrypoint": "Program/AndGate.smw", "expected_lock_sha256": "1" * 64,
    "expected_source_sha256": "2" * 64, "expected_semantic_ir_sha256": "3" * 64,
}
_HEAD = {"op": "insert-stock-symbol", "operation_id": "op1", "step_id": "s1", "comment": "either", "query": "or-2"}
_EXISTING = [{"handle": 4, "mode": "existing", "signal_id": "s_in1", "signal_type": None, "name": None},
             {"handle": 5, "mode": "existing", "signal_id": "s_in2", "signal_type": None, "name": None}]
_NEW = {"handle": None, "mode": "create", "signal_id": "s_either", "signal_type": "digital", "name": "either"}
_LISTS = {"input_cues": ["I1", "I2"], "output_cues": ["O1"]}
_ID_CUES = {"input_cues": {"I1": {"signal_id": "s_in1"}, "I2": {"signal_id": "s_in2"}},
            "output_cues": {"O1": {"signal_id": "s_either"}}}
# The shape-refused drafts of a text-only walk, in the order it sent them.
_WALK_DRAFTS = [
    {"op": "insert-stock-symbol"},
    {**_HEAD, "parent": "Logic", **_LISTS, "signals": ["Input_1", "Input_2", "either"]},
    {**_HEAD, "parent": "Logic", **_LISTS, "signals": [{"name": "Input_1", "type": "digital"}]},
    {**_HEAD, "parent": 1, **_LISTS, "signals": [{k: v for k, v in _NEW.items() if k != "name"}]},
    {**_HEAD, "parent": 1, **_LISTS, "signals": [{**_EXISTING[0], "name": "Input_1", "signal_type": "digital"}]},
    {**_HEAD, "parent": 1, **_LISTS, "signals": [*_EXISTING, {**_NEW, "mode": "new"}]},
    {**_HEAD, "parent": 1, **_LISTS, "signals": [*_EXISTING, _NEW]},
    {**_HEAD, "parent": {"handle": 1}, **_LISTS, "signals": [*_EXISTING, _NEW]},
    {**_HEAD, "parent": {"ref": "original", "handle": 1}, **_LISTS, "signals": [*_EXISTING, _NEW]},
    {**_HEAD, "parent": {"kind": "original", "handle": 1}, **_LISTS, "signals": [*_EXISTING, _NEW]},
    {**_HEAD, "parent": {"ref": "original", "handle": 1}, "signals": [*_EXISTING, _NEW],
     "input_cues": {"I1": "s_in1", "I2": "s_in2"}, "output_cues": {"O1": "s_either"}},
    {**_HEAD, "parent": {"ref": "original", "handle": 1}, "signals": [*_EXISTING, _NEW], **_ID_CUES},
]


def _refusal(operation: dict) -> str:
    with pytest.raises(ValueError) as raised:
        ProgramEditIntentV2.from_dict({**_DRAFT, "operations": [operation]})
    return str(raised.value)


@pytest.mark.parametrize("kind", sorted(OPERATION_EXAMPLES))
def test_each_operation_example_parses_whole(kind: str) -> None:
    parsed = ProgramEditIntentV2.from_dict({**_DRAFT, "operations": [OPERATION_EXAMPLES[kind]]})
    assert parsed.operations[0].to_dict() == OPERATION_EXAMPLES[kind]
    refusal = _refusal({**OPERATION_EXAMPLES[kind], "comments": ""})
    assert json.dumps(OPERATION_EXAMPLES[kind], separators=(",", ":")) in refusal
    assert ("with provider ide" in refusal) is (kind in ("rebind-pin", "edit-device-parameter"))
    assert ("The cue keys are the module's own" in refusal) is (kind == "insert-module")


@pytest.mark.parametrize("operation", _WALK_DRAFTS)
def test_one_refused_walk_draft_carries_a_whole_valid_operation(operation: dict) -> None:
    refusal = _refusal(operation)
    example = json.dumps(OPERATION_EXAMPLES["insert-stock-symbol"], separators=(",", ":"))
    assert example in refusal and 'section "symbols" lists symbol_handle and parent_handle' in refusal
    assert len(refusal) <= 1_400


def test_a_rebind_pin_refusal_says_a_replacement_can_make_a_new_signal() -> None:
    walk = {**OPERATION_EXAMPLES["rebind-pin"], "replacement": {"ref": "local", "signal_id": "en"},
            "signals": [{"signal_id": "en", "mode": "create", "handle": None, "name": "enable", "signal_type": "digital"}]}
    refusal = _refusal(walk)
    assert 'A replacement {"ref": "new", "signal_id", "name", "signal_type"} makes a new signal.' in refusal
    new = {"ref": "new", "signal_id": "en", "name": "enable", "signal_type": "digital"}
    ProgramEditIntentV2.from_dict({**_DRAFT, "operations": [{**OPERATION_EXAMPLES["rebind-pin"], "replacement": new}]})


def test_an_unknown_operation_kind_lists_the_kinds_without_an_example() -> None:
    refusal = _refusal({"op": "add_symbol"})
    assert refusal.endswith("rebind-pin, or edit-device-parameter")


def test_intent_operation_refusal_names_missing_and_unknown_keys() -> None:
    with pytest.raises(AuthoringContractError) as raised:
        InsertStockSymbolIntentOp.from_dict(
            {"op": "insert-stock-symbol", "symbol": "or-2", "parent_handle": 1}
        )
    assert str(raised.value) == (
        "insert-stock-symbol intent operation contains unknown/missing keys: "
        "missing comment, input_cues, operation_id, output_cues, parent, query, signals, step_id; "
        "unknown parent_handle, symbol"
    )


def test_key_mismatch_lists_optional_keys_beside_unknown_ones() -> None:
    assert describe_key_mismatch({"a", "z"}, {"a"}, {"b"}) == ": unknown z; optional b"
    assert describe_key_mismatch({"a"}, {"a", "c"}, {"b"}) == ": missing c"


def test_key_mismatch_is_bounded() -> None:
    keys = {f"key{index:03d}\n" + "x" * 100 for index in range(40)}
    text = describe_key_mismatch(keys, set())
    assert text.endswith("and 28 more")
    assert "\n" not in text
    assert len(text) < 1000


_PLAN = {"project_id": "adopted/ethernetroom", "expected_lock_sha256": "1" * 64, "entrypoint": "Program/Room.smw",
         "expected_source_sha256": "2" * 64}
_PLANS = (EditPlanV14, EditPlanV15, EditPlanV16, EditPlanV17, EditPlanV18, EditPlanV19, EditPlanV20)
_DEVICE = {"op": "insert-device", "operation_id": "d1", "name": "Peer", "type_label": None, "ip_id": "40",
           "address": "127.0.0.2", "outputs": {}, "parameters": {}, "records": []}
# The shape-refused insert-device drafts of a text-only walk, in the order it sent them.
_WALK_DEVICE_DRAFTS = [
    {"op": "insert-device"},
    {**_DEVICE, "device": "3823", "input_lists": {}, "output_lists": {}, "inputs": [], "outputs": []},
    {**_DEVICE, "device": {}, "input_lists": {}, "output_lists": {}, "inputs": [], "outputs": []},
    {**_DEVICE, "device": {"code": "3823", "model": "M"}, "input_lists": {}, "output_lists": {}, "inputs": [],
     "outputs": []},
    {**_DEVICE, "device": {"code": "3823", "model": "M"}, "input_lists": {}, "output_lists": {}, "inputs": {}},
    {**_DEVICE, "device": {"code": 3823, "model": "M"}, "input_lists": {}, "output_lists": {}, "inputs": {}},
    {**_DEVICE, "device": {"code": 3823, "model": "M"}, "input_lists": [], "output_lists": [], "inputs": {}},
    {**_DEVICE, "device": {"code": 3823, "model": "M"}, "input_lists": [4, 0, 0], "output_lists": [4, 0, 0],
     "inputs": {"2": {"name": "Peer_Ready", "signal_type": "digital"}}},
    {**_DEVICE, "device": {"code": 3823, "model": "M"}, "input_lists": [4, 0, 0], "output_lists": [4, 0, 0],
     "inputs": {"I2": {"name": "Peer_Ready", "signal_type": "digital"}}},
    {**_DEVICE, "device": {"code": 3823, "model": "M"}, "input_lists": [4, 0, 0], "output_lists": [4, 0, 0],
     "inputs": {"I2": {"signal": "Peer_Ready"}}},
]


def _plan_refusal(plan: type, operation: dict) -> str:
    with pytest.raises(ValueError) as raised:
        plan.from_dict({**_PLAN, "schema_version": plan.SCHEMA, "operations": [operation]})
    return str(raised.value)


def _shown_example(refusal: str, kind: str) -> dict:
    return json.loads(refusal.split(f"A valid {kind} operation: ", 1)[1].split("}. ", 1)[0] + "}")


@pytest.mark.parametrize(("plan", "kind"), [(plan, kind) for plan in _PLANS for kind in sorted(plan.OPERATIONS)])
def test_each_device_tree_refusal_carries_an_operation_its_schema_accepts(plan: type, kind: str) -> None:
    shown = _shown_example(_plan_refusal(plan, {**DEVICE_TREE_EXAMPLES[kind], "comments": ""}), kind)
    plan.from_dict({**_PLAN, "schema_version": plan.SCHEMA, "operations": [shown]})


@pytest.mark.parametrize("operation", _WALK_DEVICE_DRAFTS)
def test_one_refused_walk_device_draft_carries_the_insert_device_example(operation: dict) -> None:
    refusal = _plan_refusal(EditPlanV20, operation)
    assert _shown_example(refusal, "insert-device") == DEVICE_TREE_EXAMPLES["insert-device"]
    assert "ip_id: two hex digits" in refusal and len(refusal) <= 1_500
