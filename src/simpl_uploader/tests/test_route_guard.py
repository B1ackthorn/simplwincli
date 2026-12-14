from __future__ import annotations

from hashlib import sha256
from io import BytesIO
import json
import stat
from types import SimpleNamespace
from unittest.mock import MagicMock

import jsonschema
import pytest

from simpl_uploader._ssh import UploadError
from simpl_uploader.tests._installed import install, members
from simpl_uploader.result import UploadResult
from simpl_uploader.route_guard import stage_verified_rollback
from simpl_uploader.transaction import deploy_transactional, restore_locked_rollback
from simpl_uploader.tests.test_transaction_unit import _fixture, TRANSACTION_SCHEMA
from simplwin_artifact.tests.test_route_preservation import make_route_lpz, use_site_route
from simplwin_assets import canonical_json
from simplwin_project import ProjectLock


class MemorySftp:
    def __init__(self):
        self.files = {}
        self.opens = []
        self.mode = stat.S_IFREG | 0o600
        self.corrupt_writes = False

    def listdir_attr(self, remote):
        return [SimpleNamespace(filename=n, st_mode=self.mode, st_size=len(v))
                for n, v in self.client.files.items()]

    def lstat(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return SimpleNamespace(st_size=len(self.files[path]), st_mode=self.mode)

    def open(self, path, mode):
        if path.startswith("/program01/"):
            return BytesIO(self.client.files[path.rsplit("/", 1)[1]])
        self.opens.append((path, mode))
        if "x" in mode and path in self.files:
            raise FileExistsError(path)
        if "w" not in mode:
            return BytesIO(self.files[path])
        owner = self

        class Writer(BytesIO):
            def close(self):
                if not self.closed:
                    value = self.getvalue()
                    owner.files[path] = b"x" * len(value) if owner.corrupt_writes else value
                super().close()

        return Writer()

    def get_channel(self):
        return self

    def settimeout(self, value):
        pass

    def close(self):
        pass


def _stage_inputs(tmp_path):
    path = tmp_path / "rollback.lpz"
    path.write_bytes(b"retained rollback bytes")
    identity = {"sha256": sha256(path.read_bytes()).hexdigest(), "bytes": path.stat().st_size}
    sftp = MemorySftp()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    return path, identity, sftp, client


def test_rollback_staging_is_exclusive_verified_and_reusable(tmp_path):
    path, identity, sftp, client = _stage_inputs(tmp_path)
    first = stage_verified_rollback(client, path, identity, slot=1, timeout=3)
    assert first["verified"] is first["retained"] is True
    assert first["reused"] is False
    assert sftp.opens[0] == (first["path"], "wx")
    assert first["path"].startswith("/user/simplwin-rollback-01-")
    second = stage_verified_rollback(client, path, identity, slot=1, timeout=3)
    assert second["reused"] is True
    assert sum(mode == "wx" for _, mode in sftp.opens) == 1
    assert sftp.files[first["path"]] == path.read_bytes()


@pytest.mark.parametrize("problem", ["corrupt-write", "existing-different-bytes", "symlink"])
def test_bad_rollback_staging_never_passes_verification(tmp_path, problem):
    path, identity, sftp, client = _stage_inputs(tmp_path)
    remote = f"/user/simplwin-rollback-01-{identity['sha256']}.lpz"
    if problem == "corrupt-write":
        sftp.corrupt_writes = True
    else:
        sftp.files[remote] = b"x" * identity["bytes"]
    if problem == "symlink":
        sftp.mode = stat.S_IFLNK | 0o777
    with pytest.raises(UploadError) as exc:
        stage_verified_rollback(client, path, identity, slot=1, timeout=3)
    assert exc.value.fail_stage == "rollback_stage"
    if problem != "corrupt-write":
        assert all(mode != "wx" for _, mode in sftp.opens)


def _transaction_inputs(tmp_path, monkeypatch, *, candidate_has_tunnel=True):
    use_site_route(tmp_path, monkeypatch)
    new, rollback, lock, build, policy, known_hosts, identity, scenario = _fixture(tmp_path)
    make_route_lpz(new, active=candidate_has_tunnel, compiled_on="2026/07/17 12:00:00")
    make_route_lpz(rollback)
    policy_value = json.loads(policy.read_text())
    policy_value.update(runtime_truth_table_required=False, route={"kind": "site-socks5", "node": "NODE", "program_slot": 1})
    policy.write_bytes(canonical_json(policy_value))
    lock_value = json.loads(lock.read_text())
    for reference in lock_value["assets"]:
        if reference["asset_id"].startswith("targets/"):
            reference["sha256"] = sha256(policy.read_bytes()).hexdigest()
        if reference["asset_id"].startswith("rollback/"):
            reference["sha256"] = sha256(rollback.read_bytes()).hexdigest()
    lock.write_bytes(canonical_json(lock_value))
    build_value = json.loads(build.read_text())
    build_value["project"]["lock_sha256"] = ProjectLock.load(lock).sha256
    build_value["artifacts"][0].update(sha256=sha256(new.read_bytes()).hexdigest(), bytes=new.stat().st_size)
    build.write_bytes(canonical_json(build_value))
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", "bench.example=socks5://NODE@localhost:7103/127.0.0.1")
    sftp = MemorySftp()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    sftp.client = client
    client.files = members(rollback)
    connect = MagicMock(return_value=client)
    monkeypatch.setattr("simpl_uploader.transaction.open_ssh", connect)
    monkeypatch.setattr("simpl_uploader.transaction.capture_target_identity_on_client", lambda *a, **k: {
        "identity_sha256": identity, "host_key": {"type": "ssh-ed25519", "sha256": "3" * 64}})
    monkeypatch.setattr("simpl_uploader.transaction._run_progcomments", lambda *a, **k: "Compiled On: 2026/07/16 09:30:00\r\n")
    return dict(lpz_path=new, build_result_path=build, lock_path=lock, rollback_lpz_path=rollback,
        target_policy_path=policy, actor_id="agent/test", user="operator", password="fixture",
        known_hosts=known_hosts, slot=1), sftp, connect


def test_transaction_refuses_missing_tunnel_before_ssh(tmp_path, monkeypatch):
    args, _, connect = _transaction_inputs(tmp_path, monkeypatch, candidate_has_tunnel=False)
    with pytest.raises(ValueError, match="SITE-ROUTE-DEPENDENCY-INVALID"):
        deploy_transactional(**args, upload_fn=lambda *a, **k: pytest.fail("loaded candidate"))
    connect.assert_not_called()


def test_transaction_stages_verified_rollback_before_candidate_load(tmp_path, monkeypatch):
    args, sftp, connect = _transaction_inputs(tmp_path, monkeypatch)

    def load(*a, **k):
        assert len(sftp.files) == 1
        assert next(iter(sftp.files.values())) == args["rollback_lpz_path"].read_bytes()
        return install(k["session"], a[0], UploadResult(success=True))

    result = deploy_transactional(**args, upload_fn=load).to_dict()
    assert result["state"] == "committed"
    assert result["route_preservation"]["passed"] is True
    assert result["rollback_staging"]["verified"] is True
    jsonschema.validate(result, TRANSACTION_SCHEMA)
    connect.assert_called_once()


def test_transaction_does_not_load_if_backup_readback_fails(tmp_path, monkeypatch):
    args, sftp, _ = _transaction_inputs(tmp_path, monkeypatch)
    sftp.corrupt_writes = True
    result = deploy_transactional(**args, upload_fn=lambda *a, **k: pytest.fail("loaded candidate"))
    assert result.state == "aborted"
    assert result.to_dict()["fail_stage"] == "rollback_stage"


def test_restore_cannot_remove_its_own_tunnel(tmp_path, monkeypatch):
    args, _, connect = _transaction_inputs(tmp_path, monkeypatch)
    make_route_lpz(args["rollback_lpz_path"], active=False)
    lock_value = json.loads(args["lock_path"].read_text())
    for reference in lock_value["assets"]:
        if reference["asset_id"].startswith("rollback/"):
            reference["sha256"] = sha256(args["rollback_lpz_path"].read_bytes()).hexdigest()
    args["lock_path"].write_bytes(canonical_json(lock_value))
    del args["lpz_path"], args["build_result_path"]
    with pytest.raises(ValueError, match="SITE-ROUTE-DEPENDENCY-INVALID"):
        restore_locked_rollback(**args)
    connect.assert_not_called()


def test_restore_stages_its_locked_package_before_loading(tmp_path, monkeypatch):
    args, sftp, connect = _transaction_inputs(tmp_path, monkeypatch)
    del args["lpz_path"], args["build_result_path"]

    def load(*a, **k):
        assert next(iter(sftp.files.values())) == args["rollback_lpz_path"].read_bytes()
        return install(k["session"], a[0], UploadResult(success=True, compiled_on_remote="2026/07/16 09:30:00"))

    result = restore_locked_rollback(**args, upload_fn=load).to_dict()
    assert result["state"] == "restored"
    assert result["route_dependency"]["instance"]["label"]
    assert result["rollback_staging"]["verified"] is True
    connect.assert_called_once()


@pytest.mark.parametrize("condition", ["dropped", "changed", "connected"])
def test_routed_recovery_never_reconnects_or_overwrites_a_changed_slot(tmp_path, monkeypatch, condition):
    args, sftp, connect = _transaction_inputs(tmp_path, monkeypatch)
    monkeypatch.setattr("simplwin_session.probe.read_banner", lambda *a, **k: pytest.fail("unexpected probe"))
    loads = []

    def load(path, *args, session, **kwargs):
        loads.append(path)
        assert session is sftp.client
        if len(loads) == 2:
            return install(session, path, UploadResult(success=True))
        result = install(session, path, UploadResult(success=False, fail_stage="verify", program_path="candidate"))
        if condition == "dropped":
            session.open_sftp.side_effect = OSError("session lost")
        elif condition == "changed":
            session.files["unrelated"] = b"new file"
        return result

    result = deploy_transactional(**args, upload_fn=load).to_dict()
    connect.assert_called_once()
    assert result["rollback_staging"]["verified"] is True
    if condition == "connected":
        assert len(loads) == 2 and result["state"] == "rolled_back"
        assert sftp.client.files == members(args["rollback_lpz_path"])
    else:
        assert len(loads) == 1 and result["state"] == "rollback_failed"
        if condition == "changed":
            assert sftp.client.files["unrelated"] == b"new file"
