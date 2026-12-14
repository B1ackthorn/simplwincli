import json

import pytest

from simplwin_controller import SimplWinController
from simplwin_transaction.swap import schema_report


def test_controller_schema_discovery_is_shared_and_readonly():
    result = SimplWinController().execute("processor.swap.plan", {"action": "schema"})
    assert result.success
    assert result.data == schema_report()


@pytest.mark.parametrize("action", ("prepare", "execute", "recover", "status", {"credential-sentinel": "/private/path-sentinel"}))
def test_no_live_actions_are_admitted(action):
    result = SimplWinController().execute("processor.swap.plan", {"action": action})
    assert not result.success
    assert result.reason == "SWAP-UNSUPPORTED-ACTION"


@pytest.mark.parametrize("payload", (
    {"action": "plan"},
    {"action": "schema", "credential-sentinel": "/private/path-sentinel"},
    {"action": "plan", "source": "/private/path-sentinel", "packet": {"secret": "credential-sentinel"}},
))
def test_invalid_inputs_are_path_private(payload):
    result = SimplWinController().execute("processor.swap.plan", payload)
    assert not result.success
    assert result.reason == "SWAP-PACKET-INVALID"
    assert "sentinel" not in json.dumps(result.to_dict())
