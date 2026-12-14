from __future__ import annotations

import json
from pathlib import Path

from simpl_uploader.transaction import TransactionalDeployResult
from simplwin_controller import ControllerConfig, SimplWinController


ROOT = Path(__file__).resolve().parents[3]


def test_program_deploy_adapter_uses_transaction_policy_and_secret_reference(
    tmp_path: Path, monkeypatch
) -> None:
    policy = tmp_path / "target-policy.json"
    policy.write_text(
        json.dumps(
            {
                "schema_version": "simplwin.target-policy/v1",
                "target_id": "lab/bench",
                "target_profile": "crestron/cp4/lab-v1",
                "endpoint": {"host": "bench.example", "port": 22},
                "identity_sha256": "1" * 64,
                "classification": "lab",
                "allowed_slots": [1],
                "transactional_deploy": True,
                "runtime_truth_table_required": True,
            }
        ),
        encoding="utf-8",
    )
    expected = {
        "schema_version": "simplwin.deploy-transaction/v1",
        "success": True,
        "state": "committed",
    }
    captured = {}

    def fake_deploy(**kwargs):
        captured.update(kwargs)
        return TransactionalDeployResult(expected)

    monkeypatch.setattr("simpl_uploader.deploy_transactional", fake_deploy)
    monkeypatch.setenv("SIMPLWIN_TEST_PROCESSOR_SECRET", "sentinel")
    controller = SimplWinController(
        ControllerConfig(repo_root=ROOT, live_host_allowlist=("bench.example",))
    )
    result = controller.execute(
        "program.deploy",
        {
            "action": "run",
            "acknowledge_source_freshness_unproven": True,
            "host": "bench.example",
            "lpz_path": str(tmp_path / "new.lpz"),
            "build_result": str(tmp_path / "compile-result.json"),
            "lock": str(tmp_path / "simplwin.lock.json"),
            "rollback_lpz_path": str(tmp_path / "rollback.lpz"),
            "target_policy": str(policy),
            "truth_table_path": str(tmp_path / "runtime-truth-table.json"),
            "actor_id": "agent/codex",
            "known_hosts": str(tmp_path / "known_hosts"),
            "password_env": "SIMPLWIN_TEST_PROCESSOR_SECRET",
            "slot": 1,
        },
        authorize_live=True,
    )

    assert result.success is True
    assert result.result_kind == "success"
    assert captured["password"] == "sentinel"
    assert captured["actor_id"] == "agent/codex"
    assert captured["target_policy_path"] == str(policy)
    assert captured["truth_table_path"] == str(tmp_path / "runtime-truth-table.json")
    assert result.source_freshness == {
        "established": False,
        "basis": "caller_supplied_artifact",
        "note": (
            "this invocation deployed an artifact it did not build; "
            "same-invocation source freshness is not established. "
            "digest binding, lock membership, target identity, "
            "prestate verification, and rollback are unaffected."
        ),
    }


def test_program_deploy_adapter_requires_an_explicit_action(tmp_path: Path) -> None:
    controller = SimplWinController(
        ControllerConfig(repo_root=ROOT, live_host_allowlist=("bench.example",))
    )
    result = controller.execute(
        "program.deploy",
        {"host": "bench.example", "lpz_path": str(tmp_path / "new.lpz")},
        authorize_live=True,
    )
    assert result.result_kind == "invalid_input"
    assert "no default" in result.reason


def test_program_deploy_run_refuses_without_the_freshness_acknowledgement(
    tmp_path: Path, monkeypatch
) -> None:
    called = []
    monkeypatch.setattr(
        "simpl_uploader.deploy_transactional", lambda **kwargs: called.append(kwargs)
    )
    monkeypatch.setenv("CRESTRON_PASS", "sentinel")
    controller = SimplWinController(
        ControllerConfig(repo_root=ROOT, live_host_allowlist=("bench.example",))
    )
    policy = tmp_path / "target-policy.json"
    policy.write_text("{}", encoding="utf-8")
    for bad_ack in (None, False, "true", 1, "yes"):
        payload = {
            "action": "run",
            "host": "bench.example",
            "lpz_path": str(tmp_path / "new.lpz"),
            "build_result": str(tmp_path / "compile-result.json"),
            "lock": str(tmp_path / "simplwin.lock.json"),
            "rollback_lpz_path": str(tmp_path / "rollback.lpz"),
            "target_policy": str(policy),
            "actor_id": "agent/codex",
            "known_hosts": str(tmp_path / "known_hosts"),
        }
        if bad_ack is not None:
            payload["acknowledge_source_freshness_unproven"] = bad_ack
        result = controller.execute("program.deploy", payload, authorize_live=True)
        assert result.result_kind == "invalid_input"
        assert result.success is False
        assert "acknowledge_source_freshness_unproven" in result.reason
    assert called == []


def test_program_deploy_adapter_rejects_host_policy_mismatch(
    tmp_path: Path, monkeypatch
) -> None:
    policy = tmp_path / "target-policy.json"
    policy.write_text(
        json.dumps(
            {
                "schema_version": "simplwin.target-policy/v1",
                "target_id": "lab/other",
                "target_profile": "crestron/cp4/lab-v1",
                "endpoint": {"host": "other.example", "port": 22},
                "identity_sha256": "1" * 64,
                "classification": "lab",
                "allowed_slots": [1],
                "transactional_deploy": True,
                "runtime_truth_table_required": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CRESTRON_PASS", "sentinel")
    controller = SimplWinController(
        ControllerConfig(repo_root=ROOT, live_host_allowlist=("bench.example",))
    )
    result = controller.execute(
        "program.deploy",
        {
            "action": "run",
            "acknowledge_source_freshness_unproven": True,
            "host": "bench.example",
            "lpz_path": "new.lpz",
            "build_result": "compile-result.json",
            "lock": "simplwin.lock.json",
            "rollback_lpz_path": "rollback.lpz",
            "target_policy": str(policy),
            "actor_id": "agent/codex",
            "known_hosts": "known_hosts",
            "slot": 1,
        },
        authorize_live=True,
    )
    assert result.result_kind == "invalid_input"
    assert "policy host disagree" in result.reason
