from __future__ import annotations

import json

from simplwin_session import cli


def test_cli_routes_bounded_diagnostics_without_password_argument(monkeypatch, capsys):
    called = {}

    def fake(host, **kwargs):
        called.update(host=host, **kwargs)
        return {"status": "incomplete", "observations": [{"command": "ver"}]}

    monkeypatch.setattr(cli, "diagnose_processor", fake)
    code = cli.main([
        "diagnose", "fixture.invalid", "--slot", "2", "--username", "operator",
        "--credential-ref", "env-dev:TEST_SECRET", "--known-hosts", "/tmp/known_hosts",
    ])
    assert code == 1
    assert called["slot"] == 2
    assert called["credential_ref"] == "env-dev:TEST_SECRET"
    assert json.loads(capsys.readouterr().out)["observations"] == [{"command": "ver"}]
