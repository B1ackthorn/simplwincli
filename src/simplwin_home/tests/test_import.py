from __future__ import annotations

from hashlib import sha256
import io
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import zipfile

import pytest

from simplwin_fsio import write_atomic
from simplwin_home.importer import (
    IMPORT_DIRECTORY,
    HomeImportError,
    handoff_home_import,
    plan_home_import,
)
from simplwin_home.package import build_home_pkg
from simplwin_home.layout import EXTENSION_TARGET, HomeNames
from simplwin_home.tests.test_package import fixture_members
from simplwin_session.connection import SessionAuthenticationRefused


DESTINATION = f"{IMPORT_DIRECTORY}/HomeDriver.pkg"
SECRET = "fixture-owner-secret"


def _members(layout: HomeNames | None = None) -> dict[str, bytes]:
    members = fixture_members(layout)
    dat = layout.driver_dat if layout else "HomeDriver.dat"
    metadata = json.loads(members[dat])
    metadata.update({
        "driverId": "53bd9b56-d1d1-4935-b8c0-f80e7db50926",
        "manufacturer": "Example Manufacturer",
        "baseModel": "Example Remote Support",
        "communication": {"type": "Cloud"},
        "supportedPlatforms": ["4-Series"],
    })
    members[dat] = json.dumps(metadata).encode()
    return members


def _write_inputs(root: Path, members: dict[str, bytes] | None = None, layout: HomeNames | None = None) -> SimpleNamespace:
    members = members or _members(layout)
    driver = layout.driver if layout else "HomeDriver"
    dll = f"{driver}.dll"
    data, package_receipt = build_home_pkg(members, '"status" "Restart"', dat_generation="generated-from-locked-source", layout=layout)
    package = root / f"{driver}.pkg"
    package.write_bytes(data)
    receipt = {
        "schema_version": "simplwin.home-project-result/v1",
        "success": True,
        "provider": "vendor-licensed-local",
        "artifacts": [
            {"relative_path": dll, "sha256": package_receipt["member_hashes"][dll], "bytes": len(members[dll])},
            {"relative_path": package.name, "sha256": package_receipt["sha256"], "bytes": len(data)},
        ],
        "generated_metadata": {"driver_assembly": {"version": "1.0.0.0", "class_name": f"{driver}.{driver}Main"}},
        "package": package_receipt,
        "project": {"project_id": "example/homedriver-linux", "lock_sha256": "0" * 64},
    }
    build_result = root / "build-result.json"
    if layout is not None:
        receipt["project"]["target_profile"] = EXTENSION_TARGET
    build_result.write_text(json.dumps(receipt))
    known_hosts = root / "known_hosts"
    known_hosts.write_text("home.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture\n")
    return SimpleNamespace(package=package, receipt=build_result, known_hosts=known_hosts, data=data, doc=receipt)


def _plan(inputs: SimpleNamespace, host: str = "home.invalid") -> dict:
    return plan_home_import(inputs.package, inputs.receipt, host=host, known_hosts=inputs.known_hosts)


class Lost(EOFError):
    pass


class FakeSftp:
    def __init__(self, *, directories=(IMPORT_DIRECTORY, "/user", "/user/ThirdPartyDrivers"), files=None):
        self.directories = set(directories)
        self.files = dict(files or {})
        self.faults: dict[str, object] = {}
        self.calls: list[tuple[str, str]] = []
        self.timeout = None
        self.closed = False
        self.after_rename = None
        self.corrupt_readback = False
        self.links: dict[str, str] = {}
        self.timeouts: list[float] = []

    def get_channel(self):
        def settimeout(value):
            self.timeout = value
            self.timeouts.append(value)
        return SimpleNamespace(settimeout=settimeout)

    def _fault(self, name: str) -> None:
        fault = self.faults.get(name)
        if isinstance(fault, BaseException):
            raise fault

    def stat(self, path):
        self.calls.append(("stat", path))
        self._fault("stat:" + path)
        if path in self.directories:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_size=0)
        if path in self.files:
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=len(self.files[path]))
        raise FileNotFoundError(2, "No such file")

    def lstat(self, path):
        self.calls.append(("lstat", path))
        self._fault("lstat:" + path)
        if path in self.links:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_size=len(self.links[path]))
        return self.stat(path)

    def open(self, path, mode):
        self.calls.append(("open-" + mode, path))
        self._fault("open-" + mode)
        if "x" in mode:
            if path in self.files or path in self.links:
                raise OSError("Failure")
            self.files[path] = b""
            return _Writer(self, path)
        return io.BytesIO(b"X" + self.files[path][1:] if self.corrupt_readback else self.files[path])

    def rename(self, old, new):
        self.calls.append(("rename", f"{old}->{new}"))
        self._fault("rename-before")
        if new in self.files or new in self.links:
            raise OSError("Failure")
        self.files[new] = self.files.pop(old)
        self._fault("rename-after")
        if self.after_rename:
            self.after_rename(self)

    def remove(self, path):
        self.calls.append(("remove", path))
        self._fault("remove")
        del self.files[path]

    def mkdir(self, path):  # pragma: no cover - must never be called
        raise AssertionError("handoff must never create directories")

    def close(self):
        self.closed = True


class _Writer:
    def __init__(self, sftp: FakeSftp, path: str) -> None:
        self.sftp, self.path, self.writes = sftp, path, 0

    def write(self, chunk):
        self.writes += 1
        fault = self.sftp.faults.get("write")
        if isinstance(fault, BaseException):
            raise fault
        self.sftp.files[self.path] += chunk

    def close(self):
        pass


class FakeConnection:
    def __init__(self, sftp: FakeSftp) -> None:
        self.sftp = sftp
        self.sftp_opens = 0
        self.closed = False

    def open_sftp(self, timeout=None):
        self.sftp_opens += 1
        self.sftp_timeout = timeout
        return self.sftp

    def remote_host_key(self):
        return "ssh-ed25519", b"fixture-host-key"

    def close(self):
        self.closed = True


def _run(inputs, plan, sftp, tmp_path, monkeypatch, **overrides):
    monkeypatch.setenv("HOME_IMPORT_TEST_PASS", SECRET)
    connections: list[FakeConnection] = []

    def factory():
        connections.append(FakeConnection(sftp))
        return connections[-1]

    options = dict(
        host="home.invalid", known_hosts=inputs.known_hosts, expected_plan_sha256=plan["plan_sha256"],
        authorize_write=True, username="owner", credential_ref="env-dev:HOME_IMPORT_TEST_PASS",
        lease_dir=tmp_path / "leases", transport_factory=factory, nonce="0123abcd",
    )
    options.update(overrides)
    receipt = handoff_home_import(inputs.package, inputs.receipt, **options)
    assert SECRET not in json.dumps(receipt)
    _validate("home-import-receipt-v1.schema.json", receipt)
    return receipt, connections


def _validate(name: str, document: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((Path(__file__).resolve().parents[1] / "schemas" / name).read_text())
    jsonschema.validators.validator_for(schema)(schema).validate(document)


def _staged(plan) -> str:
    return f"/user/simplwin-home-{plan['plan_sha256'][:16]}-0123abcd.partial"


def test_standalone_extension_handoff_reads_credentials_at_call_time(tmp_path, monkeypatch):
    layout = HomeNames.extension("ExampleFixture")
    inputs = _write_inputs(tmp_path, layout=layout)
    plan = _plan(inputs)
    _validate("home-import-plan-v1.schema.json", plan)
    credentials = tmp_path / "console.env"
    write_atomic(credentials, f"CRESTRON_USER=fixture\nCRESTRON_PASS={SECRET}\n".encode())
    sftp = FakeSftp()
    result, connections = _run(inputs, plan, sftp, tmp_path, monkeypatch, username=None,
                               credential_ref=None, credential_file=credentials)
    assert len(connections) == 1 and result["status"] == "handed-off"
    assert sftp.files[f"{IMPORT_DIRECTORY}/{layout.package}"] == inputs.data


def test_plan_is_offline_stable_and_binds_bytes_driver_target_and_destination(tmp_path):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    assert plan == _plan(inputs)
    _validate("home-import-plan-v1.schema.json", plan)
    assert plan["schema_version"] == "simplwin.home-import-plan/v1"
    assert plan["package"]["sha256"] == sha256(inputs.data).hexdigest()
    assert plan["driver"]["driver_id"] == "53bd9b56-d1d1-4935-b8c0-f80e7db50926"
    assert plan["catalog_replacement_key"] == ["Example Manufacturer", "Example Remote Support", "Cloud"]
    assert plan["target"]["known_hosts_sha256"] == sha256(inputs.known_hosts.read_bytes()).hexdigest()
    assert plan["destination"]["import_directory"] == "/user/ThirdPartyDrivers/Import"
    assert plan["destination"]["create_directories"] is False
    assert "driver-activation" in plan["not_performed"] and "reboot" in plan["not_performed"]
    assert "remaining_gates" not in plan
    legacy = ["sftp-import-folder-spelling", "sftp-exclusive-create-and-rename-semantics", "home-setup-driver-activation"]
    _validate("home-import-plan-v1.schema.json", {**plan, "remaining_gates": legacy})
    assert str(tmp_path) not in json.dumps(plan)
    body = dict(plan)
    digest = body.pop("plan_sha256")
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert digest == sha256(canonical).hexdigest()


@pytest.mark.parametrize("tamper", [
    "package-byte", "not-zip", "receipt-hash", "receipt-member", "receipt-dll", "receipt-failed",
    "receipt-duplicate", "receipt-generated", "receipt-not-json", "wrong-name", "symlink",
])
def test_plan_refuses_malformed_or_tampered_inputs(tmp_path, tamper):
    inputs = _write_inputs(tmp_path)
    doc = inputs.doc
    if tamper == "package-byte":
        raw = bytearray(inputs.data)
        raw[len(raw) // 2] ^= 1
        inputs.package.write_bytes(bytes(raw))
    elif tamper == "not-zip":
        inputs.package.write_bytes(b"PK\x03\x04" + b"\0" * 64)
    elif tamper == "receipt-hash":
        doc["package"]["sha256"] = "f" * 64
    elif tamper == "receipt-member":
        doc["package"]["member_hashes"]["HomeDriver.dat"] = "0" * 64
    elif tamper == "receipt-dll":
        doc["artifacts"][0]["sha256"] = "0" * 64
    elif tamper == "receipt-failed":
        doc["success"] = False
    elif tamper == "receipt-generated":
        doc["generated_metadata"]["driver_assembly"]["version"] = "9.9.9.9"
    elif tamper == "wrong-name":
        renamed = tmp_path / "Other.pkg"
        inputs.package.rename(renamed)
        inputs.package = renamed
    elif tamper == "symlink":
        real = tmp_path / "real.pkg"
        inputs.package.rename(real)
        inputs.package.symlink_to(real)
    if tamper.startswith("receipt-") and tamper not in {"receipt-duplicate", "receipt-not-json"}:
        inputs.receipt.write_text(json.dumps(doc))
    if tamper == "receipt-duplicate":
        inputs.receipt.write_text(json.dumps(doc)[:-1] + ', "success": true}')
    if tamper == "receipt-not-json":
        inputs.receipt.write_bytes(b"\xff not json")
    with pytest.raises(HomeImportError):
        _plan(inputs)


def test_plan_refuses_member_tampered_even_with_matching_hash_receipt(tmp_path):
    members = _members()
    members["HomeDriver.dat"] = json.dumps({**json.loads(members["HomeDriver.dat"]), "className": "Missing.Type"}).encode()
    with pytest.raises(Exception):
        _write_inputs(tmp_path, members)
    inputs = _write_inputs(tmp_path)
    with zipfile.ZipFile(inputs.package, "a") as archive:
        archive.writestr("extra.txt", b"smuggled")
    receipt = json.loads(inputs.receipt.read_text())
    receipt["package"]["sha256"] = sha256(inputs.package.read_bytes()).hexdigest()
    inputs.receipt.write_text(json.dumps(receipt))
    with pytest.raises(HomeImportError, match="member names"):
        _plan(inputs)


def test_successful_handoff_uses_one_connection_and_never_claims_activation(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    receipt, connections = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert receipt["status"] == "handed-off" and receipt["failure"] is None
    assert sftp.files[DESTINATION] == inputs.data
    assert _staged(plan) not in sftp.files
    assert len(connections) == 1 and connections[0].sftp_opens == 1 and connections[0].closed
    assert receipt["transport_factory_attempts"] == 1
    assert sftp.timeout == 20.0 and sftp.closed
    assert receipt["claims"] == {
        "file_handoff": "complete", "catalog_import": "not-claimed", "driver_activation": "not-performed",
        "running_version": "not-observed", "rollback": "not-performed",
    }
    assert receipt["remote"]["destination_observation"] == "present-exact-size"
    assert receipt["remaining_gates"] == ["driver-activation-not-checked"]
    legacy = ["sftp-import-folder-spelling", "sftp-exclusive-create-and-rename-semantics", "home-setup-driver-activation"]
    _validate("home-import-receipt-v1.schema.json", {**receipt, "remaining_gates": legacy})
    assert receipt["host_key"]["type"] == "ssh-ed25519"
    order = [call for call in sftp.calls if call[0] in {"open-wx", "open-rb", "rename"}]
    assert [call[0] for call in order] == ["open-wx", "open-rb", "rename"]
    assert all(path.startswith("/user/") for _, path in sftp.calls if "->" not in path)


def test_existing_destination_is_preserved_and_nothing_is_staged(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp(files={DESTINATION: b"customer package"})
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("refused", "destination_occupied")
    assert sftp.files == {DESTINATION: b"customer package"}
    assert receipt["remote"]["destination"] == "preserved-existing"
    assert receipt["remaining_gates"] == []


def test_missing_import_folder_is_refused_without_creating_it(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp(directories=("/user",))
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("refused", "import_directory_absent")
    assert sftp.files == {}
    sftp = FakeSftp(directories=("/user",), files={IMPORT_DIRECTORY: b"file"})
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert receipt["failure"] == "import_directory_not_directory"


def test_drift_and_missing_authorization_refuse_before_any_connection(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    with pytest.raises(HomeImportError) as refused:
        _run(inputs, plan, sftp, tmp_path, monkeypatch, authorize_write=False)
    assert refused.value.code == "authorization_required"
    with pytest.raises(HomeImportError) as drift:
        _run(inputs, plan, sftp, tmp_path, monkeypatch, host="other.invalid")
    assert drift.value.code == "plan_drift"
    inputs.known_hosts.write_text("home.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRotated\n")
    with pytest.raises(HomeImportError) as rotated:
        _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert rotated.value.code == "plan_drift"
    with pytest.raises(HomeImportError) as credential:
        _run(inputs, _plan(inputs), sftp, tmp_path, monkeypatch, credential_ref="plain-password")
    assert credential.value.code == "credential_invalid"
    assert sftp.calls == []


def test_authentication_refusal_is_one_attempt_and_never_retried(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    attempts = []

    def refused():
        attempts.append(1)
        raise SessionAuthenticationRefused("refused")

    receipt, _ = _run(inputs, plan, FakeSftp(), tmp_path, monkeypatch, transport_factory=refused)
    assert (receipt["status"], receipt["failure"]) == ("refused", "authentication_refused")
    assert attempts == [1] and receipt["transport_factory_attempts"] == 1


def test_a_second_owner_is_refused_before_connecting(tmp_path, monkeypatch):
    from simplwin_session.actor import TargetKey, owned_transport

    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    with owned_transport(TargetKey("home.invalid", 22), lambda: FakeConnection(sftp),
                         operation="diagnostics", lease_dir=tmp_path / "leases"):
        receipt, connections = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("refused", "session_already_owned")
    assert connections == [] and receipt["transport_factory_attempts"] == 0


def test_definite_upload_failure_removes_only_own_staging(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.faults["write"] = PermissionError(13, "denied")
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("failed", "upload_refused")
    assert receipt["remote"]["staging"] == "removed" and sftp.files == {}


def test_lost_upload_reply_stops_without_further_requests(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.faults["write"] = TimeoutError("timed out")
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("failed", "transport_lost")
    assert receipt["remote"]["staging"] == "unknown" and receipt["remote"]["destination"] == "untouched"
    assert not any(call[0] in {"rename", "remove", "open-rb"} for call in sftp.calls)


def test_readback_mismatch_refuses_the_handoff(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.corrupt_readback = True
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("failed", "readback_mismatch")
    assert DESTINATION not in sftp.files and receipt["remote"]["staging"] == "removed"
    assert not any(call[0] == "rename" for call in sftp.calls)


def test_destination_appearing_during_upload_is_preserved(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    original = sftp.open

    def racing_open(path, mode):
        stream = original(path, mode)
        if "x" in mode:
            sftp.files[DESTINATION] = b"another installer"
        return stream

    sftp.open = racing_open
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("failed", "destination_occupied")
    assert sftp.files == {DESTINATION: b"another installer"}


def test_definite_rename_refusal_cleans_up(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.faults["rename-before"] = OSError("Failure")
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("failed", "rename_refused")
    assert sftp.files == {} and receipt["claims"]["file_handoff"] == "not-complete"


def test_lost_rename_reply_is_uncertain_not_success(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.faults["rename-after"] = Lost()
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("uncertain", "handoff_reply_lost")
    assert receipt["claims"]["file_handoff"] == "uncertain"
    assert receipt["claims"]["catalog_import"] == "not-claimed"
    assert receipt["remote"]["destination"] == "unknown"
    assert not any(call[0] == "remove" for call in sftp.calls)


def test_consumed_file_is_reported_without_claiming_import(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.after_rename = lambda fs: fs.files.pop(DESTINATION)
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert receipt["status"] == "handed-off"
    assert receipt["remote"]["destination_observation"] == "absent-possibly-consumed"
    assert receipt["claims"]["catalog_import"] == "not-claimed"


def test_whole_handoff_deadline_is_enforced(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    ticks = iter(range(0, 10_000, 4))
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch, deadline_seconds=30, clock=lambda: next(ticks))
    assert receipt["failure"] == "deadline_exceeded"
    assert DESTINATION not in sftp.files
    assert receipt["status"] in {"refused", "failed"}
    assert receipt["remote"]["staging"] in {"not-created", "removed", "left-behind"}
    assert receipt["claims"]["file_handoff"] == "not-complete"


def test_bounds_are_validated_before_connection(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    for overrides in ({"timeout": 0}, {"deadline_seconds": 5}, {"expected_plan_sha256": "A" * 64}, {"nonce": "../x"}):
        with pytest.raises(HomeImportError):
            _run(inputs, plan, FakeSftp(), tmp_path, monkeypatch, **overrides)
    with pytest.raises(HomeImportError):
        plan_home_import(inputs.package, inputs.receipt, host="bad host", known_hosts=inputs.known_hosts)
    with pytest.raises(HomeImportError):
        plan_home_import(inputs.package, inputs.receipt, host="home.invalid", port=0, known_hosts=inputs.known_hosts)


def test_cli_plan_then_handoff_parity(tmp_path, monkeypatch, capsys):
    from simplwin_home import cli

    inputs = _write_inputs(tmp_path)
    common = ["--package", str(inputs.package), "--build-result", str(inputs.receipt),
              "--host", "home.invalid", "--known-hosts", str(inputs.known_hosts)]
    assert cli.main(["import-plan", *common]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan == _plan(inputs)
    assert cli.main(["import-handoff", *common, "--plan-sha256", plan["plan_sha256"], "--username", "owner",
                     "--credential-ref", "env-dev:HOME_IMPORT_TEST_PASS"]) == 2
    assert "authorization_required" in capsys.readouterr().err
    seen = {}

    def fake(package, receipt, **kwargs):
        seen.update(kwargs)
        return {"status": "uncertain"}

    monkeypatch.setattr(cli, "handoff_home_import", fake)
    assert cli.main(["import-handoff", *common, "--plan-sha256", plan["plan_sha256"], "--username", "owner",
                     "--credential-ref", "env-dev:HOME_IMPORT_TEST_PASS", "--authorize-write"]) == 3
    assert seen["authorize_write"] is True and seen["expected_plan_sha256"] == plan["plan_sha256"]
    assert "password" not in seen





@pytest.mark.parametrize("fault", [OSError(5, "Input/output error"), BrokenPipeError(32, "pipe"),
                                   RuntimeError("SSHException-like"), TimeoutError("timed out")])
def test_unclassified_rename_errors_are_uncertain_never_refused(tmp_path, monkeypatch, fault):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.faults["rename-before"] = fault
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("uncertain", "handoff_reply_lost")
    assert receipt["claims"]["file_handoff"] == "uncertain"
    assert not any(call[0] == "remove" for call in sftp.calls)


def test_status_refusal_after_an_effective_rename_is_uncertain(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.faults["rename-after"] = OSError("Failure")
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("uncertain", "handoff_reply_lost")
    assert {"step": "reconcile-rename", "outcome": "inconclusive"} in receipt["steps"]
    assert sftp.files[DESTINATION] == inputs.data


def test_status_refusal_is_definite_only_when_reconciliation_proves_no_rename(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.faults["rename-before"] = PermissionError(13, "denied")
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("failed", "rename_refused")
    assert {"step": "reconcile-rename", "outcome": "not-renamed"} in receipt["steps"]
    assert sftp.files == {}


@pytest.mark.parametrize("name", ["destination", "staging"])
def test_dangling_symlinks_are_foreign_paths_and_preserved(tmp_path, monkeypatch, name):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    path = DESTINATION if name == "destination" else _staged(plan)
    sftp.links[path] = "/user/missing-target"
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert receipt["status"] == "refused"
    assert receipt["failure"] == ("destination_occupied" if name == "destination" else "staging_name_occupied")
    assert sftp.links == {path: "/user/missing-target"} and sftp.files == {}
    assert not any(call[0] in {"open-wx", "rename", "remove"} for call in sftp.calls)


def test_exclusive_open_collision_never_removes_the_foreign_file(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    original = sftp.open

    def collide(path, mode):
        if "x" in mode:
            sftp.files[path] = b"foreign"
        return original(path, mode)

    sftp.open = collide
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch)
    assert (receipt["status"], receipt["failure"]) == ("failed", "upload_refused")
    assert receipt["remote"]["staging"] == "not-created"
    assert sftp.files == {_staged(plan): b"foreign"}
    assert not any(call[0] == "remove" for call in sftp.calls)


def test_default_connection_trusts_the_planned_snapshot_not_the_path(tmp_path, monkeypatch):
    import simplwin_session.transports as transports

    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    planned = inputs.known_hosts.read_bytes()
    seen = {}

    def factory(host, port, **kwargs):
        seen.update(kwargs)
        inputs.known_hosts.write_text("home.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAttacker\n")
        return lambda: FakeConnection(FakeSftp())

    monkeypatch.setattr(transports, "validated_sftp_factory", factory)
    receipt, _ = _run(inputs, plan, None, tmp_path, monkeypatch, transport_factory=None)
    assert receipt["status"] == "handed-off"
    assert seen["known_hosts_snapshot"] == planned
    assert sha256(seen["known_hosts_snapshot"]).hexdigest() == plan["target"]["known_hosts_sha256"]
    assert "known_hosts" not in seen


def test_every_request_is_bounded_by_timeout_and_remaining_budget(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    now = [0.0]

    def clock():
        now[0] += 3.0
        return now[0]

    receipt, connections = _run(inputs, plan, sftp, tmp_path, monkeypatch, deadline_seconds=60, timeout=20, clock=clock)
    assert receipt["status"] == "handed-off"
    assert connections[0].sftp_timeout <= 20
    assert sftp.timeouts and max(sftp.timeouts) <= 20 and min(sftp.timeouts) < 20


def test_spent_budget_skips_cleanup_and_reports_left_behind(tmp_path, monkeypatch):
    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    sftp = FakeSftp()
    sftp.corrupt_readback = True
    original = sftp.open
    now = [0.0]

    def clock():
        return now[0]

    def slow_open(path, mode):
        if mode == "rb":
            now[0] = 1_000.0
        return original(path, mode)

    sftp.open = slow_open
    receipt, _ = _run(inputs, plan, sftp, tmp_path, monkeypatch, clock=clock)
    assert receipt["failure"] == "deadline_exceeded"
    assert receipt["remote"]["staging"] == "left-behind"
    assert {"step": "remove-staging", "outcome": "deadline"} in receipt["steps"]
    assert not any(call[0] == "remove" for call in sftp.calls)


def test_watchdog_closes_the_connection_and_a_rename_it_interrupts_is_uncertain(tmp_path, monkeypatch):
    import simplwin_home.importer as importer

    inputs = _write_inputs(tmp_path)
    plan = _plan(inputs)
    fired = {}

    def watchdog(seconds, action):
        fired["seconds"], fired["action"] = seconds, action
        fired["cancelled"] = 0
        def cancel():
            fired["cancelled"] += 1
        return cancel

    monkeypatch.setattr(importer, "_start_watchdog", watchdog)
    sftp = FakeSftp()

    def rename(old, new):
        fired["action"]()
        raise EOFError("channel closed by deadline")

    sftp.rename = rename
    receipt, connections = _run(inputs, plan, sftp, tmp_path, monkeypatch, deadline_seconds=45)
    assert fired["seconds"] == 45 and fired["cancelled"] >= 1
    assert connections[0].closed
    assert (receipt["status"], receipt["failure"]) == ("uncertain", "handoff_reply_lost")
