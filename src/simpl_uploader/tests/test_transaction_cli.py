from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import MagicMock

from jsonschema import Draft202012Validator
import pytest

from simpl_uploader.transaction_cli import main, write_record


ROOT = Path(__file__).resolve().parents[3]
TRANSACTION_SCHEMA = json.loads(
    (ROOT / "src/simpl_uploader/schemas/transaction-result-v1.schema.json").read_bytes()
)


def _valid_transaction_document(**overrides: object) -> dict:
    base = {
        "schema_version": "simplwin.deploy-transaction/v1",
        "transaction_id": "0" * 32,
        "actor_id": "agent/test",
        "target": {},
        "project": {},
        "artifact": {},
        "rollback_artifact": {},
        "runtime_scenario": {
            "required": False,
            "provided": False,
            "scenario_id": None,
            "scenario_sha256": None,
            "scenario_bytes": None,
            "result": None,
        },
        "started_utc": "2026-08-24T00:00:00Z",
        "success": True,
        "state": "committed",
        "fail_stage": None,
        "fail_reason": None,
        "finished_utc": "2026-08-24T00:00:01Z",
        "attestation_sha256": "a" * 64,
    }
    base.update(overrides)
    return base


def test_live_run_requires_explicit_authorization_before_secret_or_files(
    monkeypatch, capsys
) -> None:
    monkeypatch.delenv("CRESTRON_PASS", raising=False)
    code = main(
        [
            "run",
            "--lpz",
            "new.lpz",
            "--build-result",
            "compile-result.json",
            "--lock",
            "simplwin.lock.json",
            "--rollback-lpz",
            "rollback.lpz",
            "--target-policy",
            "target-policy.json",
            "--actor-id",
            "agent/test",
            "--slot",
            "1",
            "--known-hosts",
            "known_hosts",
        ]
    )
    assert code == 2
    assert "requires --authorize-live" in capsys.readouterr().err


def test_inspect_reports_missing_secret_as_bounded_error(monkeypatch, capsys) -> None:
    monkeypatch.delenv("SIMPLWIN_TEST_MISSING_SECRET", raising=False)
    code = main(
        [
            "inspect",
            "--host",
            "bench.example",
            "--known-hosts",
            "known_hosts",
            "--password-env",
            "SIMPLWIN_TEST_MISSING_SECRET",
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    assert "credential environment variable is unset" in captured.err
    assert "Traceback" not in captured.err


def test_inspect_takes_its_login_from_a_credential_file(monkeypatch, tmp_path, capsys) -> None:
    secret = tmp_path / "console.env"
    secret.write_text("CRESTRON_USER=operator\nCRESTRON_PASS=sentinel-password\n")
    secret.chmod(0o600)
    monkeypatch.delenv("CRESTRON_PASS", raising=False)
    inspect = MagicMock(return_value={"schema_version": "simplwin.target-identity/v1"})
    monkeypatch.setattr("simpl_uploader.transaction_cli.inspect_target_identity", inspect)

    code = main(["inspect", "--host", "bench.example", "--known-hosts", "known_hosts",
                 "--credential-file", str(secret)])

    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert inspect.call_args.args[:3] == ("bench.example", "operator", "sentinel-password")
    assert "sentinel-password" not in captured.out + captured.err


def test_a_credential_file_without_a_user_keeps_the_user_flag(monkeypatch, tmp_path, capsys) -> None:
    secret = tmp_path / "console.env"
    secret.write_text("CRESTRON_PASS=sentinel-password\n")
    secret.chmod(0o600)
    inspect = MagicMock(return_value={"schema_version": "simplwin.target-identity/v1"})
    monkeypatch.setattr("simpl_uploader.transaction_cli.inspect_target_identity", inspect)

    code = main(["inspect", "--host", "bench.example", "--known-hosts", "known_hosts", "--user", "installer",
                 "--credential-file", str(secret)])

    assert code == 0, capsys.readouterr().err
    assert inspect.call_args.args[1:3] == ("installer", "sentinel-password")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_a_credential_file_others_can_read_is_refused_without_its_contents(monkeypatch, tmp_path, capsys) -> None:
    secret = tmp_path / "console.env"
    secret.write_text("CRESTRON_PASS=sentinel-password\n")
    secret.chmod(0o644)
    inspect = MagicMock()
    monkeypatch.setattr("simpl_uploader.transaction_cli.inspect_target_identity", inspect)

    code = main(["inspect", "--host", "bench.example", "--known-hosts", "known_hosts",
                 "--credential-file", str(secret)])

    captured = capsys.readouterr()
    assert code == 2
    assert "must be owned by this user with mode 0600" in captured.err
    assert "sentinel-password" not in captured.out + captured.err
    inspect.assert_not_called()


def test_live_run_forwards_runtime_truth_table(monkeypatch, capsys) -> None:
    monkeypatch.setenv("SIMPLWIN_TEST_SECRET", "sentinel")
    result = MagicMock()
    result.to_dict.return_value = {
        "schema_version": "simplwin.deploy-transaction/v1",
        "success": True,
        "state": "committed",
    }
    deploy = MagicMock(return_value=result)
    monkeypatch.setattr("simpl_uploader.transaction_cli.deploy_transactional", deploy)

    code = main(
        [
            "run",
            "--lpz",
            "new.lpz",
            "--build-result",
            "compile-result.json",
            "--lock",
            "simplwin.lock.json",
            "--rollback-lpz",
            "rollback.lpz",
            "--target-policy",
            "target-policy.json",
            "--truth-table",
            "runtime-truth-table.json",
            "--actor-id",
            "agent/test",
            "--slot",
            "1",
            "--known-hosts",
            "known_hosts",
            "--password-env",
            "SIMPLWIN_TEST_SECRET",
            "--authorize-live",
            "--acknowledge-source-freshness-unproven",
        ]
    )

    assert code == 0
    assert (
        deploy.call_args.kwargs["truth_table_path"].name == "runtime-truth-table.json"
    )
    captured = capsys.readouterr()
    assert "sentinel" not in captured.out
    printed = json.loads(captured.out)
    assert printed["source_freshness"] == {
        "established": False,
        "basis": "caller_supplied_artifact",
        "note": (
            "this invocation deployed an artifact it did not build; "
            "same-invocation source freshness is not established. "
            "digest binding, lock membership, target identity, "
            "prestate verification, and rollback are unaffected."
        ),
    }


def test_live_run_result_validates_against_its_own_declared_schema(
    monkeypatch, capsys
) -> None:
    monkeypatch.setenv("SIMPLWIN_TEST_SECRET", "sentinel")
    result = MagicMock()
    result.to_dict.return_value = _valid_transaction_document()
    monkeypatch.setattr(
        "simpl_uploader.transaction_cli.deploy_transactional",
        MagicMock(return_value=result),
    )

    code = main(
        [
            "run",
            "--lpz",
            "new.lpz",
            "--build-result",
            "compile-result.json",
            "--lock",
            "simplwin.lock.json",
            "--rollback-lpz",
            "rollback.lpz",
            "--target-policy",
            "target-policy.json",
            "--actor-id",
            "agent/test",
            "--slot",
            "1",
            "--known-hosts",
            "known_hosts",
            "--password-env",
            "SIMPLWIN_TEST_SECRET",
            "--authorize-live",
            "--acknowledge-source-freshness-unproven",
        ]
    )

    assert code == 0
    printed = json.loads(capsys.readouterr().out)
    Draft202012Validator(TRANSACTION_SCHEMA).validate(printed)
    assert printed["source_freshness"]["established"] is False


def test_pre_existing_result_without_source_freshness_still_validates() -> None:
    document = _valid_transaction_document()
    assert "source_freshness" not in document
    Draft202012Validator(TRANSACTION_SCHEMA).validate(document)


def test_live_run_refuses_without_freshness_acknowledgement(
    monkeypatch, capsys
) -> None:
    monkeypatch.setenv("SIMPLWIN_TEST_SECRET", "sentinel")
    deploy = MagicMock()
    monkeypatch.setattr("simpl_uploader.transaction_cli.deploy_transactional", deploy)

    code = main(
        [
            "run",
            "--lpz",
            "new.lpz",
            "--build-result",
            "compile-result.json",
            "--lock",
            "simplwin.lock.json",
            "--rollback-lpz",
            "rollback.lpz",
            "--target-policy",
            "target-policy.json",
            "--actor-id",
            "agent/test",
            "--slot",
            "1",
            "--known-hosts",
            "known_hosts",
            "--password-env",
            "SIMPLWIN_TEST_SECRET",
            "--authorize-live",
        ]
    )

    assert code == 2
    assert (
        "--acknowledge-source-freshness-unproven" in capsys.readouterr().err
    )
    deploy.assert_not_called()


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_result_accepts_a_real_directory_under_a_linked_ancestor(tmp_path):
    real = tmp_path / "real"
    root = real / "results"
    root.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)

    write_record(alias / "results" / "record.json", {"ok": True})
    assert (root / "record.json").read_bytes() == b'{\n  "ok": true\n}\n'

    (root / "linked.json").symlink_to(root / "absent.json")
    with pytest.raises(ValueError, match="result path must not already exist"):
        write_record(alias / "results" / "linked.json", {"ok": True})
    assert not (root / "absent.json").exists()


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_unwritable_result_refuses_before_any_build_or_contact(
    monkeypatch, tmp_path, capsys
) -> None:
    monkeypatch.setenv("SIMPLWIN_TEST_SECRET", "sentinel")
    real = tmp_path / "real"
    real.mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(real, target_is_directory=True)
    build = MagicMock()
    monkeypatch.setattr(
        "simpl_uploader.transaction_cli.build_and_deploy_transactional", build
    )

    code = main(
        [
            "build-and-run",
            "--manifest",
            "simplwin.project.json",
            "--lock",
            "simplwin.lock.json",
            "--store",
            "store",
            "--build-output",
            "out",
            "--rollback-lpz",
            "rollback.lpz",
            "--target-policy",
            "target-policy.json",
            "--actor-id",
            "agent/test",
            "--slot",
            "1",
            "--result",
            str(linked / "record.json"),
            "--known-hosts",
            "known_hosts",
            "--password-env",
            "SIMPLWIN_TEST_SECRET",
            "--authorize-live",
        ]
    )

    assert code == 2
    build.assert_not_called()
    refusal = json.loads(capsys.readouterr().err)
    assert refusal["detail"] == "result parent must be an existing non-symlink directory"
    assert list(real.iterdir()) == []


def test_record_of_a_finished_run_survives_a_result_that_cannot_be_written(
    monkeypatch, tmp_path, capsys
) -> None:
    monkeypatch.setenv("SIMPLWIN_TEST_SECRET", "sentinel")
    destination = tmp_path / "record.json"
    document = _valid_transaction_document(
        success=False, state="rollback_failed", fail_stage="auth_budget"
    )

    def deploy(**_kwargs: object) -> MagicMock:
        destination.write_text("written by someone else", encoding="utf-8")
        result = MagicMock()
        result.to_dict.return_value = document
        return result

    monkeypatch.setattr("simpl_uploader.transaction_cli.deploy_transactional", deploy)

    code = main(
        [
            "run",
            "--lpz",
            "new.lpz",
            "--build-result",
            "compile-result.json",
            "--lock",
            "simplwin.lock.json",
            "--rollback-lpz",
            "rollback.lpz",
            "--target-policy",
            "target-policy.json",
            "--actor-id",
            "agent/test",
            "--slot",
            "1",
            "--result",
            str(destination),
            "--known-hosts",
            "known_hosts",
            "--password-env",
            "SIMPLWIN_TEST_SECRET",
            "--authorize-live",
            "--acknowledge-source-freshness-unproven",
        ]
    )

    assert code == 6
    err = capsys.readouterr().err
    record, _, refusal = err.partition("}\n{")
    assert json.loads(record + "}")["transaction_id"] == document["transaction_id"]
    assert json.loads("{" + refusal)["detail"] == "result path must not already exist"
    assert destination.read_text(encoding="utf-8") == "written by someone else"
