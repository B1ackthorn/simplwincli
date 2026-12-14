from dataclasses import replace
from hashlib import sha256
import json
from unittest.mock import Mock, patch
import zipfile

from jsonschema import Draft202012Validator
import pytest

from simpl_uploader.transaction import deploy_transactional
from simplwin_artifact.ir_preservation import IrPreservationError
from simplwin_artifact.tests.test_ir_preservation import archive, ir_members
from simplwin_assets import AssetRef, canonical_json
from simplwin_project import ProjectLock

from .test_transaction_unit import (
    TRANSACTION_SCHEMA, _fixture, _truth_result, _upload_result,
)


def _inputs(tmp_path, *, candidate_count=2, candidate_extra_bytes=4):
    new, rollback, lock_path, build_path, policy, hosts, identity, scenario = _fixture(tmp_path)
    for path, count, extra in ((rollback, 2, 4), (new, candidate_count, candidate_extra_bytes)):
        if not count:
            continue
        with zipfile.ZipFile(path) as source:
            original_boot = source.read("boot.bt")
        members = ir_members(count, extra_bytes=extra)
        members["boot.bt"] = original_boot + members["boot.bt"]
        archive(path, members)
    lock = ProjectLock.load(lock_path)
    lock = replace(lock, assets=tuple(
        AssetRef(item.asset_id, item.version, sha256(rollback.read_bytes()).hexdigest())
        if item.asset_id.startswith("rollback/") else item
        for item in lock.assets
    ))
    lock_path.write_bytes(canonical_json(lock.to_dict()))
    build = json.loads(build_path.read_text())
    build["project"]["lock_sha256"] = lock.sha256
    build["artifacts"][0].update(
        sha256=sha256(new.read_bytes()).hexdigest(), bytes=new.stat().st_size
    )
    build_path.write_bytes(canonical_json(build))
    return {
        "lpz_path": new, "rollback_lpz_path": rollback,
        "lock_path": lock_path, "build_result_path": build_path,
        "target_policy_path": policy, "known_hosts": hosts,
        "truth_table_path": scenario, "slot": 1,
        "actor_id": "agent/test", "user": "admin", "password": "sentinel",
    }, identity


@pytest.mark.parametrize("count,extra_bytes", [(0, 0), (1, 20), (2, 0)])
def test_regression_refuses_before_connecting_or_invoking_upload(tmp_path, count, extra_bytes):
    inputs, _ = _inputs(tmp_path, candidate_count=count, candidate_extra_bytes=extra_bytes)
    upload = Mock()
    with patch("simpl_uploader.transaction.open_ssh") as connect:
        with pytest.raises(IrPreservationError, match="IR-PRESERVATION-REGRESSION"):
            deploy_transactional(**inputs, upload_fn=upload)
    connect.assert_not_called()
    upload.assert_not_called()


def test_preserved_ir_reaches_deployment_and_records_both_inventories(tmp_path):
    inputs, identity = _inputs(tmp_path)
    from ._installed import install, slot_client
    client = slot_client(inputs["rollback_lpz_path"])
    upload = Mock(side_effect=lambda path, *a, **kw: install(client, path, _upload_result(success=True)))
    with (
        patch("simpl_uploader.transaction.open_ssh", return_value=client),
        patch("simpl_uploader.transaction.capture_target_identity_on_client", return_value={
            "identity_sha256": identity,
            "host_key": {"type": "ssh-ed25519", "sha256": "3" * 64},
        }),
        patch("simpl_uploader.transaction._run_progcomments", return_value="Compiled On: 2026/07/16 09:30:00\r\n"),
    ):
        result = deploy_transactional(
            **inputs, upload_fn=upload,
            truth_table_fn=Mock(return_value=_truth_result(inputs["truth_table_path"])),
        )
    assert result.success is True
    upload.assert_called_once()
    record = result.to_dict()
    Draft202012Validator(TRANSACTION_SCHEMA).validate(record)
    gate = record["ir_preservation"]
    assert gate["passed"] is True
    assert gate["candidate"]["num_ir_data"] == gate["incumbent"]["num_ir_data"] == 2
    assert gate["candidate"]["ird_sha256"] == gate["incumbent"]["ird_sha256"]
