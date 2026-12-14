from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import zipfile

from jsonschema import Draft202012Validator
import pytest

from simplwin_assets import AssetRef, canonical_json
from simplwin_project import ProjectLock
from simpl_uploader._identity import capture_target_identity_on_client
from simpl_uploader._ssh import UploadError
from simpl_uploader._truth_table import DigitalTruthTableScenario
from simpl_uploader.result import UploadResult
from simpl_uploader.transaction import TargetPolicy, deploy_transactional


ROOT = Path(__file__).resolve().parents[3]
TRANSACTION_SCHEMA = json.loads(
    (ROOT / "src/simpl_uploader/schemas/transaction-result-v1.schema.json").read_text(
        encoding="utf-8"
    )
)
POLICY_SCHEMA = json.loads(
    (ROOT / "src/simpl_uploader/schemas/target-policy-v1.schema.json").read_text(
        encoding="utf-8"
    )
)
IDENTITY_SCHEMA = json.loads(
    (ROOT / "src/simpl_uploader/schemas/target-identity-v1.schema.json").read_text(
        encoding="utf-8"
    )
)


def _lpz(root: Path, name: str, compiled_on: str) -> Path:
    path = root / name
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("boot.bt", f"[File]\nCompileDateTime={compiled_on}\n")
    return path


def _hash(path: Path) -> tuple[str, int]:
    payload = path.read_bytes()
    return sha256(payload).hexdigest(), len(payload)


def _fixture(tmp_path: Path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    new = _lpz(tmp_path, "new.lpz", "2026/07/17 12:00:00")
    rollback = _lpz(tmp_path, "rollback.lpz", "2026/07/16 09:30:00")
    identity = "2" * 64
    policy = {
        "schema_version": "simplwin.target-policy/v1",
        "target_id": "lab/bench-processor",
        "target_profile": "crestron/cp4/lab-v1",
        "endpoint": {"host": "bench.example", "port": 22},
        "identity_sha256": identity,
        "classification": "lab",
        "allowed_slots": [1, 3],
        "transactional_deploy": True,
        "runtime_truth_table_required": True,
    }
    policy_path = tmp_path / "target-policy.json"
    policy_path.write_bytes(canonical_json(policy))
    policy_digest, _ = _hash(policy_path)
    rollback_digest, _ = _hash(rollback)
    scenario_value = {
        "schema_version": "simplwin.digital-truth-table-scenario/v1",
        "scenario_id": "logic/transaction-smoke",
        "steps": [
            {
                "name": "input-high",
                "input_signum": 0x1001,
                "input_value": 1,
                "restore_input_value": 0,
                "output_signum": 0x2002,
                "expected_output_value": 1,
                "timeout_sec": 1,
            }
        ],
        "aggregate_timeout_sec": 2,
    }
    scenario_path = tmp_path / "runtime-truth-table.json"
    scenario_path.write_bytes(canonical_json(scenario_value))
    scenario_digest, _ = _hash(scenario_path)
    lock = ProjectLock(
        project_id="example/transaction-probe",
        project_sha256="1" * 64,
        target_profile="crestron/cp4/lab-v1",
        snapshots=(),
        assets=(
            AssetRef("targets/lab/bench-policy", "1.0", policy_digest),
            AssetRef("rollback/lab/bench-slot1", "1.0", rollback_digest),
            AssetRef("scenarios/lab/transaction-smoke", "1.0", scenario_digest),
        ),
        overrides={},
        source_digests={},
        created_utc="2026-07-17T00:00:00Z",
    )
    lock_path = tmp_path / "simplwin.lock.json"
    lock_path.write_bytes(canonical_json(lock.to_dict()))
    digest, size = _hash(new)
    build_result = {
        "schema_version": "simpl-compiler.project-result/v1",
        "success": True,
        "operation": "program.compile.native",
        "project": {
            "project_id": lock.project_id,
            "project_sha256": lock.project_sha256,
            "lock_sha256": lock.sha256,
            "target_profile": lock.target_profile,
        },
        "artifacts": [{"name": new.name, "sha256": digest, "bytes": size}],
    }
    result_path = tmp_path / "compile-result.json"
    result_path.write_bytes(canonical_json(build_result))
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("bench.example ssh-ed25519 AAAAfixture\n", encoding="utf-8")
    return (
        new,
        rollback,
        lock_path,
        result_path,
        policy_path,
        known_hosts,
        identity,
        scenario_path,
    )


def _upload_result(*, success: bool, mutated: bool = False) -> UploadResult:
    result = UploadResult(
        success=success,
        fail_stage=None if success else "verify",
        fail_reason=None if success else "running identity mismatch",
    )
    if mutated:
        result.program_path = "/simpl/app01/new.lpz"
    return result


def _truth_result(
    scenario_path: Path, *, passed: bool = True, observed_output: int | None = 1
) -> dict:
    scenario = DigitalTruthTableScenario.load(scenario_path)
    return {
        "schema_version": "simplwin.digital-truth-table-scenario-result/v1",
        "scenario_id": scenario.scenario_id,
        "scenario_sha256": scenario.sha256,
        "slot": 1,
        "passed": passed,
        "fail_stage": None if passed else "runtime_scenario",
        "fail_reason": None if passed else "expected output was not observed",
        "steps": [
            {
                "name": "input-high",
                "input_signum": 0x1001,
                "input_value": 1,
                "restore_input_value": 0,
                "observed_input_value": 1,
                "output_signum": 0x2002,
                "expected_output_value": 1,
                "observed_output_value": observed_output,
                "matched": observed_output == 1,
                "latency_sec": 0.125,
                "evidence_sha256": "4" * 64,
            }
        ],
        "cleanup": [
            {
                "input_signum": 0x1001,
                "restore_input_value": 0,
                "observed_input_value": 0,
                "matched": True,
                "latency_sec": 0.05,
                "evidence_sha256": "5" * 64,
            }
        ],
    }


def _run(
    tmp_path: Path,
    upload_fn,
    *,
    observed_identity: str | None = None,
    runtime_identity: str | None = None,
    running: str | None = None,
    truth_table_fn=None,
    runtime_connect_error: Exception | None = None,
):
    (
        new,
        rollback,
        lock,
        build,
        policy,
        known_hosts,
        identity,
        scenario,
    ) = _fixture(tmp_path)
    from ._installed import install, slot_client

    client = slot_client(rollback)
    def transfer(path, *args, **kwargs):
        assert kwargs["session"] is client
        return install(client, path, upload_fn(path, *args, **kwargs))

    observed = observed_identity or identity
    runtime_observed = runtime_identity or identity
    running_value = running if running is not None else "2026/07/16 09:30:00"
    if truth_table_fn is None:
        truth_table_fn = MagicMock(return_value=_truth_result(scenario))
    with (
        patch(
            "simpl_uploader.transaction.open_ssh",
            return_value=client,
            side_effect=[client],
        ),
        patch(
            "simpl_uploader.transaction.capture_target_identity_on_client",
            side_effect=[
                {
                    "identity_sha256": observed,
                    "host_key": {"type": "ssh-ed25519", "sha256": "3" * 64},
                },
                runtime_connect_error or {
                    "identity_sha256": runtime_observed,
                    "host_key": {"type": "ssh-ed25519", "sha256": "3" * 64},
                },
            ],
        ),
        patch(
            "simpl_uploader.transaction._run_progcomments",
            return_value=f"Compiled On: {running_value}\r\n",
        ),
    ):
        result = deploy_transactional(
            lpz_path=new,
            build_result_path=build,
            lock_path=lock,
            rollback_lpz_path=rollback,
            target_policy_path=policy,
            actor_id="agent/codex",
            user="admin",
            password="sentinel",
            known_hosts=known_hosts,
            slot=1,
            truth_table_path=scenario,
            upload_fn=transfer,
            truth_table_fn=truth_table_fn,
        )
    Draft202012Validator(TRANSACTION_SCHEMA).validate(result.to_dict())
    return result, client


def test_target_policy_schema_and_loader(tmp_path: Path) -> None:
    *_, policy_path, _known_hosts, _identity, _scenario = _fixture(tmp_path)
    value = json.loads(policy_path.read_text())
    Draft202012Validator.check_schema(POLICY_SCHEMA)
    Draft202012Validator(POLICY_SCHEMA).validate(value)
    policy = TargetPolicy.load(policy_path)
    assert policy.target_id == "lab/bench-processor"
    assert policy.allowed_slots == (1, 3)
    assert policy.runtime_truth_table_required is True

    value["allowed_slots"] = [{}]
    policy_path.write_bytes(canonical_json(value))
    with pytest.raises(ValueError, match="allowed_slots"):
        TargetPolicy.load(policy_path)


def test_identity_capture_hashes_pinned_key_and_bounded_probes() -> None:
    key = MagicMock()
    key.asbytes.return_value = b"public-key-bytes"
    key.get_name.return_value = "ssh-ed25519"
    transport = MagicMock()
    transport.get_remote_server_key.return_value = key
    client = MagicMock()
    client.get_transport.return_value = transport

    def response(payload: bytes):
        stdin = MagicMock()
        stdout = MagicMock()
        stderr = MagicMock()
        stdout.read.return_value = payload
        stderr.read.return_value = b""
        stdout.channel.recv_exit_status.return_value = 0
        return stdin, stdout, stderr

    client.exec_command.side_effect = [
        response(b"CP4 2.8006\r\n"),
        response(b"bench-processor\r\n"),
    ]
    result = capture_target_identity_on_client(client, op_timeout_sec=5.0)

    assert result["responses"] == {"ver": "CP4 2.8006", "hostname": "bench-processor"}
    Draft202012Validator.check_schema(IDENTITY_SCHEMA)
    Draft202012Validator(IDENTITY_SCHEMA).validate(result)
    core = {
        key: value
        for key, value in result.items()
        if key not in {"identity_sha256", "responses"}
    }
    assert result["identity_sha256"] == sha256(canonical_json(core)).hexdigest()

    with pytest.raises(UploadError, match="identity timeout"):
        capture_target_identity_on_client(client, op_timeout_sec=float("inf"))


def test_successful_transaction_commits_content_bound_attestation(
    tmp_path: Path,
) -> None:
    upload = MagicMock(return_value=_upload_result(success=True, mutated=True))
    result, client = _run(tmp_path, upload)
    report = result.to_dict()

    assert result.success is True
    assert result.state == "committed"
    assert report["runtime_scenario"]["result"]["passed"] is True
    assert report["rollback"] == {"attempted": False, "success": None}
    unsigned = dict(report)
    digest = unsigned.pop("attestation_sha256")
    assert digest == sha256(canonical_json(unsigned)).hexdigest()
    Draft202012Validator.check_schema(TRANSACTION_SCHEMA)
    Draft202012Validator(TRANSACTION_SCHEMA).validate(report)
    assert upload.call_count == 1
    assert client.close.call_count == 1


def test_target_or_prestate_mismatch_aborts_before_mutation(tmp_path: Path) -> None:
    upload = MagicMock()
    target_result, _ = _run(tmp_path / "target", upload, observed_identity="9" * 64)
    prestate_result, _ = _run(tmp_path / "prestate", upload, running="other")

    assert (target_result.state, target_result.report["fail_stage"]) == (
        "aborted",
        "target_identity",
    )
    assert (prestate_result.state, prestate_result.report["fail_stage"]) == (
        "aborted",
        "pre_state",
    )
    upload.assert_not_called()


def test_failed_mutation_restores_and_verifies_known_good_lpz(tmp_path: Path) -> None:
    upload = MagicMock(
        side_effect=[
            _upload_result(success=False, mutated=True),
            _upload_result(success=True, mutated=True),
        ]
    )
    result, _ = _run(tmp_path, upload)

    assert result.success is False
    assert result.state == "rolled_back"
    assert result.report["rollback"]["attempted"] is True
    assert result.report["rollback"]["success"] is True
    assert upload.call_count == 2


def test_runtime_truth_table_failure_rolls_back_successful_load(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path / "prepare")
    failed_truth = MagicMock(
        return_value=_truth_result(fixture[-1], passed=False, observed_output=0)
    )
    upload = MagicMock(
        side_effect=[
            _upload_result(success=True, mutated=True),
            _upload_result(success=True, mutated=True),
        ]
    )

    result, _ = _run(tmp_path / "run", upload, truth_table_fn=failed_truth)

    assert result.state == "rolled_back"
    assert result.report["fail_stage"] == "runtime_scenario"
    assert result.report["runtime_scenario"]["result"]["passed"] is False
    assert upload.call_count == 2


def test_runtime_target_identity_is_rechecked_before_stimulus(tmp_path: Path) -> None:
    truth = MagicMock()
    upload = MagicMock(
        side_effect=[
            _upload_result(success=True, mutated=True),
            _upload_result(success=True, mutated=True),
        ]
    )

    result, _ = _run(
        tmp_path,
        upload,
        runtime_identity="9" * 64,
        truth_table_fn=truth,
    )

    assert result.state == "rollback_failed"
    assert result.report["fail_stage"] == "target_identity"
    truth.assert_not_called()
    assert upload.call_count == 1


def test_invalid_runtime_provider_result_is_sanitized_and_rolled_back(
    tmp_path: Path,
) -> None:
    truth = MagicMock(side_effect=RuntimeError("secret provider detail"))
    upload = MagicMock(
        side_effect=[
            _upload_result(success=True, mutated=True),
            _upload_result(success=True, mutated=True),
        ]
    )

    result, _ = _run(tmp_path, upload, truth_table_fn=truth)

    assert result.state == "rolled_back"
    assert result.report["fail_stage"] == "runtime_scenario_contract"
    assert "secret" not in json.dumps(result.to_dict())


def test_uncertain_partial_slot_copy_without_program_path_still_rolls_back(
    tmp_path: Path,
) -> None:
    partial = UploadResult(
        success=False,
        fail_stage="stage_read",
        fail_reason="copy result was lost",
    )
    upload = MagicMock(side_effect=[partial, _upload_result(success=True)])
    result, _ = _run(tmp_path, upload)
    assert result.state == "rolled_back"
    assert upload.call_count == 2


def test_unreadable_program_directory_copy_is_treated_as_mutation(
    tmp_path: Path,
) -> None:
    unreadable = UploadResult(
        success=False,
        fail_stage="stage_verify",
        fail_reason=(
            "cannot read the program-directory copy back over SFTP at "
            "'/program01/new.lpz' (console path '/simpl/app01/new.lpz'): "
            "[Errno 2] No such file"
        ),
        program_path="/simpl/app01/new.lpz",
    )
    upload = MagicMock(side_effect=[unreadable, _upload_result(success=True)])

    result, _ = _run(tmp_path, upload)

    assert result.state == "rolled_back"
    assert result.report["fail_stage"] == "stage_verify"
    assert upload.call_count == 2


def test_rollback_failure_is_a_distinct_terminal_state(tmp_path: Path) -> None:
    upload = MagicMock(
        side_effect=[
            _upload_result(success=False, mutated=True),
            _upload_result(success=False, mutated=True),
        ]
    )
    result, _ = _run(tmp_path, upload)
    assert result.state == "rollback_failed"
    assert result.report["rollback"]["success"] is False


def test_unexpected_upload_exception_conservatively_attempts_rollback(
    tmp_path: Path,
) -> None:
    upload = MagicMock(
        side_effect=[RuntimeError("provider crashed"), _upload_result(success=True)]
    )
    result, _ = _run(tmp_path, upload)
    assert result.state == "rolled_back"
    assert result.report["deployment"]["fail_stage"] == "operation_exception"
    assert upload.call_count == 2


def test_runtime_authentication_refusal_never_opens_a_rollback_connection(tmp_path):
    from simpl_uploader._ssh import UploadError

    upload = MagicMock(return_value=_upload_result(success=True))
    scenario_runner = MagicMock()
    result, _ = _run(
        tmp_path, upload, truth_table_fn=scenario_runner,
        runtime_connect_error=UploadError("auth", "refused"),
    )
    assert result.state == "rollback_failed"
    assert result.report["fail_stage"] == "auth"
    assert result.report["rollback"]["attempted"] is False
    assert result.report["rollback"]["success"] is False
    assert "unverified" in result.report["rollback"]["reason"]
    assert upload.call_count == 1
    scenario_runner.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_upload_provider_authentication_exception_remains_terminal(tmp_path, shared):
    from simpl_uploader._ssh import UploadError
    from simplwin_session.connection import SessionAuthenticationRefused

    error = SessionAuthenticationRefused("refused") if shared else UploadError("auth", "refused")
    upload = MagicMock(side_effect=error)
    result, _ = _run(tmp_path, upload)
    assert result.state == "rollback_failed"
    assert result.report["fail_stage"] == "auth"
    assert result.report["rollback"]["attempted"] is False
    assert upload.call_count == 1


def test_locked_artifact_drift_fails_before_network(tmp_path: Path) -> None:
    new, rollback, lock, build, policy, known_hosts, _identity, scenario = _fixture(
        tmp_path
    )
    with zipfile.ZipFile(new, "a") as archive:
        archive.writestr("drift.bin", b"changed")

    with patch("simpl_uploader.transaction.open_ssh") as open_ssh:
        with pytest.raises(ValueError, match="LPZ bytes disagree"):
            deploy_transactional(
                lpz_path=new,
                build_result_path=build,
                lock_path=lock,
                rollback_lpz_path=rollback,
                target_policy_path=policy,
                actor_id="agent/codex",
                user="admin",
                password="sentinel",
                known_hosts=known_hosts,
                slot=1,
                truth_table_path=scenario,
            )
    open_ssh.assert_not_called()


def test_unlocked_target_policy_drift_fails_before_network(tmp_path: Path) -> None:
    new, rollback, lock, build, policy, known_hosts, _identity, scenario = _fixture(
        tmp_path
    )
    value = json.loads(policy.read_text())
    value["classification"] = "production"
    policy.write_bytes(canonical_json(value))

    with patch("simpl_uploader.transaction.open_ssh") as open_ssh:
        with pytest.raises(ValueError, match="not an immutable asset"):
            deploy_transactional(
                lpz_path=new,
                build_result_path=build,
                lock_path=lock,
                rollback_lpz_path=rollback,
                target_policy_path=policy,
                actor_id="agent/codex",
                user="admin",
                password="sentinel",
                known_hosts=known_hosts,
                slot=1,
                truth_table_path=scenario,
            )
    open_ssh.assert_not_called()


def test_missing_or_unlocked_runtime_scenario_fails_before_network(
    tmp_path: Path,
) -> None:
    new, rollback, lock, build, policy, known_hosts, _identity, scenario = _fixture(
        tmp_path
    )
    with patch("simpl_uploader.transaction.open_ssh") as open_ssh:
        with pytest.raises(ValueError, match="requires a locked runtime truth table"):
            deploy_transactional(
                lpz_path=new,
                build_result_path=build,
                lock_path=lock,
                rollback_lpz_path=rollback,
                target_policy_path=policy,
                actor_id="agent/codex",
                user="admin",
                password="sentinel",
                known_hosts=known_hosts,
                slot=1,
            )
        changed = json.loads(scenario.read_text())
        changed["scenario_id"] = "logic/unlocked"
        scenario.write_bytes(canonical_json(changed))
        with pytest.raises(ValueError, match="not an immutable asset"):
            deploy_transactional(
                lpz_path=new,
                build_result_path=build,
                lock_path=lock,
                rollback_lpz_path=rollback,
                target_policy_path=policy,
                actor_id="agent/codex",
                user="admin",
                password="sentinel",
                known_hosts=known_hosts,
                slot=1,
                truth_table_path=scenario,
            )
    open_ssh.assert_not_called()


def test_production_policy_cannot_disable_runtime_truth_table(tmp_path: Path) -> None:
    *_, policy, _known_hosts, _identity, _scenario = _fixture(tmp_path)
    value = json.loads(policy.read_text())
    value["classification"] = "production"
    value["runtime_truth_table_required"] = False
    policy.write_bytes(canonical_json(value))

    with pytest.raises(ValueError, match="production target policy"):
        TargetPolicy.load(policy)
