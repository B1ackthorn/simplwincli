"""Synthetic transactions exercise the public entry points with no target."""
import hashlib
from types import SimpleNamespace as Record
from unittest.mock import Mock

import pytest

from simplwin_transaction import cli, engine, plan, service
from simplwin_transaction.document import TransactionError


def _arguments():
    return ["run", "trial.json", "--package", "main.lpz", "--build-result", "build.json",
            "--source", "main.smw", "--scenario", "check.json", "--target-policy", "target.json",
            "--known-hosts", "hosts", "--preserve-to", "keep"]


def test_trial_is_offline_by_default(monkeypatch):
    execute = Mock(return_value={"opened": False})
    monkeypatch.setattr(cli, "execute_transaction", execute)
    assert cli.main(_arguments()) == 0
    assert execute.call_args.kwargs["plan_only"] is True
    assert execute.call_args.kwargs["authorize_live"] is False
    assert cli.main([*_arguments(), "--authorize-live"]) == 0
    assert execute.call_args.kwargs["plan_only"] is False
    assert execute.call_args.kwargs["authorize_live"] is True


def test_conflicting_live_flags_are_refused():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([*_arguments(), "--authorize-live", "--plan-only"])


@pytest.mark.parametrize("empty", (False, True))
def test_service_refuses_before_reading_credentials(empty, monkeypatch):
    bound = Record(transaction=Record(incumbent=Record(empty=empty)))
    monkeypatch.setattr(service, "plan_transaction", lambda *a, **kw: bound)
    monkeypatch.setattr(service, "password_from_secret_ref", lambda ref: pytest.fail("read credentials"))
    with pytest.raises(TransactionError) as raised:
        service.execute_transaction(Record(), credential_ref="unused")
    assert raised.value.code == "TXN-AUTHORIZE-LIVE"


def test_running_slot_matches_target_policy_identity():
    target = Record(host_key_sha256=hashlib.sha256(b"fixture").hexdigest(), hostname="lab", ver_contains="model")
    incumbent = Record(empty=False, compile_date="stamp", require_exclusive_console=True,
                       require_friendly_registration=True)
    document = Record(target=target, incumbent=incumbent, authorization=Record(grant="test"))
    bound = Record(transaction=document, target_policy_sha256="a" * 64, target_policy={"identity_sha256": "b" * 64})
    actor = Record(remote_host_key=lambda: ("fixture", b"fixture"), target_identity_sha256=lambda timeout: "c" * 64)
    before = {"_fields": {"Compile Date/Time": "stamp"}, "_registration": "Program 2 is registered: Existing",
              "_ver": "model"}
    console = Record(actor=actor, slot=2, command_timeout=1)
    report = engine._bind_target(console, bound, before, "Host Name: lab", 1, "")
    assert not report["passed"]
    assert report["policy_identity_matches"] is False


def test_running_trial_cannot_replace_its_own_route(tmp_path, monkeypatch):
    from simpl_uploader.tests import test_target_policy_route as routes

    monkeypatch.setenv(routes.ROUTES_ENV_VAR, "192.0.2.175=socks5://SITE-NODE@127.0.0.1:7213/127.0.0.1")
    policy = routes._policy(tmp_path, route={**routes.NODE_ROUTE, "program_slot": 2})
    path = tmp_path / "policy.json"
    auth = Record(target_policy_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    target = Record(host=policy.host, port=policy.port, slot=2)
    document = Record(target=target, incumbent=Record(empty=False), authorization=auth)
    with pytest.raises(TransactionError) as raised:
        plan._target_policy(path, document)
    assert raised.value.code == "TXN-ROUTE-USES-SLOT"


@pytest.mark.parametrize("changed", ("dll", "extra", "missing", "directory", "archive"))
def test_registered_restore_refuses_any_unbound_file(changed):
    from simpl_uploader.tests.test_cpz_deploy import Processor
    from simplwin_transaction.slot import SlotSession

    device = Processor()
    device.files = {"boot.bt": b"boot", "Main.bin": b"main", "Extra.dll": b"dll"}
    device.folders = {}
    members = {name: hashlib.sha256(data).hexdigest() for name, data in device.files.items()}
    if changed == "dll":
        device.files["Extra.dll"] = b"other"
    elif changed == "extra":
        device.files["notes.txt"] = b"keep"
    elif changed == "missing":
        del device.files["Extra.dll"]
    elif changed == "directory":
        device.folders["other"] = []
    else:
        device.files["main.lpz"] = b"unrelated"

    console = SlotSession(None, slot=1, classification="lab")
    console.program_comments = lambda: {"Program File": "Main.smw", "Compiled On": "stamp"}
    console.registration = lambda: Record(output="Program 1 is registered (#): Main")
    candidate = Record(compile_date="stamp", package_name="main.lpz")
    bound = Record(installed_program=plan.InstalledProgram("Main.smw", "Main.bin", members),
                   transaction=Record(candidate=candidate), package_sha256="2" * 64)
    assert not engine._candidate_installed(console, bound, device.open_sftp())


def test_exact_verification_rejects_an_extra_nonarchive():
    from simpl_uploader.tests.test_cpz_deploy import Processor
    from simplwin_transaction.slot import SlotSession

    device = Processor()
    device.folders = {}
    device.files = {"unrelated.txt": b"keep"}
    console = SlotSession(None, slot=1, classification="lab")
    assert not console.digest_slot_files(device.open_sftp(), [], exactly=True)["passed"]


@pytest.mark.parametrize("empty", [True, False])
@pytest.mark.parametrize("contents", [b"part", b"changed!"])
def test_cleanup_never_deletes_an_unverified_upload(tmp_path, empty, contents):
    from simpl_uploader.tests.test_cpz_deploy import Processor
    from simplwin_transaction.slot import SlotSession

    device = Processor()
    device.folders = {}
    device.files = {"main.lpz": contents}
    files = device.open_sftp()
    files.close = lambda: None
    console = SlotSession(None, slot=1, classification="lab")
    console.open_files = lambda: files
    digest = hashlib.sha256(b"original").hexdigest()
    trial = Record(candidate=Record(package_name="main.lpz"), limits=Record())
    bound = Record(transaction=trial, package_sha256=digest)
    assert not console.staged_digest(files, {}, "main.lpz", digest)["passed"]
    if empty:
        report = engine._restore_empty(console, bound, loaded_program=False, sleeper=lambda _: None)
    else:
        receipt = {"files": [], "rollback_archive": "previous.lpz", "rollback_sha256": "1" * 64}
        report = engine._restore_incumbent(console, bound, tmp_path, receipt, load_attempted=False,
                                           sleeper=lambda _: None, load_settle_seconds=0)
    assert not report["passed"]
    assert device.files == {"main.lpz": contents}


def test_competing_upload_is_never_overwritten(tmp_path, monkeypatch):
    from simpl_uploader.tests.test_cpz_deploy import Processor
    from simplwin_transaction import slot

    device = Processor()
    device.folders = {}
    device.files = {}
    files = device.open_sftp()
    files.stat = lambda path: Record(st_size=len(device.files["main.lpz"]))
    console = slot.SlotSession(None, slot=1, classification="lab")
    path = tmp_path / "main.lpz"
    path.write_bytes(b"bound")
    monkeypatch.setattr(slot, "refuse_test_build_load", lambda **kwargs: None)

    def compete():
        device.files[path.name] = b"other"

    with pytest.raises(FileExistsError):
        console.stage_archive(files, path, before_write=compete, expected_inventory={},
                              expected_sha256=hashlib.sha256(b"bound").hexdigest())
    assert device.files[path.name] == b"other"


@pytest.mark.parametrize("action", [None, "commit"])
def test_production_requires_the_locked_truth_table_before_contact(tmp_path, monkeypatch, action):
    from pathlib import Path
    from zipfile import ZipFile

    from simpl_uploader.tests.test_target_policy_route import _policy

    policy = _policy(tmp_path, classification="production", runtime_truth_table_required=True)
    path = tmp_path / "policy.json"
    auth = Record(target_policy_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    target = Record(host=policy.host, port=policy.port, slot=2, host_key_sha256=hashlib.sha256(b"pin").hexdigest())
    hosts = tmp_path / "hosts"
    hosts.write_text(f"{policy.host} ssh-fixture cGlu\n")
    package = tmp_path / "main.lpz"
    with ZipFile(package, "w") as archive:
        archive.writestr("main.bin", b"main")
    source = Path("examples/and-gate/AndGate.smw")
    candidate = Record(package_name=package.name, package_sha256=hashlib.sha256(package.read_bytes()).hexdigest(),
                       source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(), package_bytes=package.stat().st_size,
                       project_sha256=None, lock_sha256=None)
    document = Record(target=target, incumbent=Record(empty=action == "commit"), authorization=auth, candidate=candidate)
    monkeypatch.setattr(plan, "load_transaction", lambda _: document)
    monkeypatch.setattr(plan, "_build_result", lambda *args: {})
    inputs = plan.TransactionInputs("trial", str(package), "built", str(source), "scenario", str(path), str(hosts), "kept")
    with pytest.raises(TransactionError, match="TXN-TRUTH-TABLE-REQUIRED"):
        service.execute_transaction(inputs, first_load_action=action, authorize_live=True, credential_ref="unused")
