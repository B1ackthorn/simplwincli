from __future__ import annotations

import hashlib
import io
import json
import stat
import zipfile
from pathlib import Path

import pytest

from simpl_uploader._identity import IDENTITY_SCHEMA
from simplwin_assets import canonical_json
from simplwin_session.tests._fakes import FakeDevice
from simpl_uploader import cpz_deploy as cpz

VER, HOSTNAME, KEY = "CP4N Cntrl Eng [v2.0]", "Host Name: BENCH", ("ssh-ed25519", b"fixture-key")
WHO = "TableStart:[ Transport Connections ]\nName |Index\n-----\n{rows}TableStart:[ Logic Connections ]"
LEFTOVER = {"old.bin": b"left by an earlier program"}


class _Attr:
    def __init__(self, filename, size, mode):
        self.filename, self.st_size, self.st_mode = filename, size, mode


class _Writer(io.BytesIO):
    def __init__(self, files, name):
        super().__init__()
        self.files, self.name = files, name

    def close(self):
        self.files[self.name] = self.getvalue()
        super().close()


class _Sftp:
    def __init__(self, device):
        self.device = device

    def _name(self, path):
        folder, _, name = path.rpartition("/")
        assert folder == "/program01", path
        return name

    def _nested(self, path):
        folder, _, name = path.rpartition("/")
        return self.device.folders.get(folder.rpartition("/")[2]) if folder != "/program01" else None, name

    def listdir(self, remote):
        if remote == "/program01":
            return sorted([*self.device.files, *self.device.folders])
        return sorted(self.device.folders[self._name(remote)])

    def listdir_attr(self, remote):
        if remote != "/program01":
            return [_Attr(name, 1, stat.S_IFREG | 0o644) for name in self.device.folders[self._name(remote)]]
        return [*(_Attr(n, len(d), stat.S_IFREG | 0o644) for n, d in sorted(self.device.files.items())),
                *(_Attr(n, 0, stat.S_IFDIR | 0o755) for n in sorted(self.device.folders))]

    def get(self, path, local):
        Path(local).write_bytes(self.device.files[self._name(path)])

    def put(self, local, path):
        self.device.files[self._name(path)] = Path(local).read_bytes()

    def remove(self, path):
        nested, name = self._nested(path)
        if nested is not None:
            nested.remove(name)
        else:
            del self.device.files[name]

    def rmdir(self, path):
        assert not self.device.folders.pop(self._name(path))

    def mkdir(self, path):
        self.device.folders[self._name(path)] = []

    def open(self, path, mode="rb"):
        nested, name = self._nested(path)
        if nested is not None:
            assert name in nested
            return io.BytesIO(name.encode())
        if "x" in mode and name in self.device.files:
            raise FileExistsError(path)
        return _Writer(self.device.files, name) if "w" in mode else io.BytesIO(self.device.files[name])


class RecordingFactory:
    def __init__(self, build):
        self.device, self.calls = build(), 0

    def __call__(self):
        self.calls += 1
        self.device.closed = False
        self.device._buf.clear()
        self.device._push("\r\nBENCH Control Console\r\nBENCH>")
        return self.device


class Processor(FakeDevice):
    def __init__(self, *, starts=True, registered=None, shells=1, folder_files=(), log_failure=False, running=False,
                 log_cut=None):
        super().__init__(prompt="BENCH", default_response=self._answer)
        self.files = dict(LEFTOVER)
        self.folders = {"hashFile.hash": list(folder_files)}
        self.registered, self.name = registered is not None, registered or ""
        self.starts, self.shells, self.log_failure, self.running = starts, shells, log_failure, running
        self.log_cut, self.reset = log_cut, False
        self.log = ["  1. Notice: SimplSharpPro[App01] # 2026-01-01 00:00:00  # an earlier run"]

    def open_sftp(self):
        return _Sftp(self)

    def remote_host_key(self):
        return KEY

    def _answer(self, command):
        if command == "ver":
            return VER
        if command == "hostname":
            return HOSTNAME
        if command == "who":
            return WHO.format(rows="SHELL Connection    |     1|*\n" * self.shells)
        if command == "taskstat":
            return "100 1 2 3 4 5 6 7 8 9 10 11 " + ("SimplSharpPro[App01]" if self.running else "systemd")
        if command == "err all":
            if self.log_cut == "always" or (self.log_cut == "after-start" and self.reset):
                return self.log[0]
            return "\n".join([*self.log, f"Total Errors Logged = {len(self.log)}"])
        if command == "progregister":
            if not self.registered:
                return "Program 5 is registered (#): Other"
            return "Program 1 is registered" + (f" (#): {self.name}" if self.name else "")
        if command.startswith("progregister -P:1 -C:"):
            self.registered, self.name = True, ""
            return ""
        if command == "progregister -P:1 -U":
            self.registered, self.name = False, ""
            return ""
        if command == "stopprogram -P:1":
            return "Program Stopped:01"
        if command == "progreset -P:1":
            self.reset = True
            info = self.files.get("ProgramInfo.config", b"").decode()
            if self.log_failure:
                self.log.append("  2. Error: CustomAppManager_1 # 2026-01-01 00:00:01  # SimplSharpPro exited ungracefully for app 1.")
            if not self.starts:
                return "Program Stopped:01"
            self.name = info.split("<FriendlyName>")[1].split("<")[0]
            self.folders["hashFile.hash"] = ["made-by-the-processor"]
            self.log.append("  3. Notice: SimplSharpPro[App01] # 2026-01-01 00:00:02  # EXAMPLE started")
            return "Initializing:01\n\x01EXAMPLE started\x03\nProgram Initialized:01"
        raise AssertionError(command)


def _archive(tmp_path: Path, **change) -> tuple[Path, Path]:
    members = {
        "Example.dll": b"MZ program", "Example.pdb": b"BSJB", "SimplSharpPro.exe": b"MZ host",
        "ProgramInfo.config": b"<ProgramInfo><RequiredInfo><FriendlyName>Example</FriendlyName>"
                              b"<EntryPoint>Example</EntryPoint></RequiredInfo><OptionalInfo>"
                              b"<CompiledOn>2026-01-01T00:00:00+00:00</CompiledOn></OptionalInfo></ProgramInfo>",
        **change,
    }
    path = tmp_path / "Example.cpz"
    with zipfile.ZipFile(path, "w") as bundle:
        for name, data in members.items():
            if data is not None:
                bundle.writestr(name, data)
    result = tmp_path / "compile-result.json"
    result.write_text(json.dumps({"success": True, "result_kind": "cpz_packaged", "artifacts": [
        {"relative_path": "Example.cpz", "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}]}))
    return path, result


def _policy(tmp_path: Path, **change) -> Path:
    core = {"schema_version": IDENTITY_SCHEMA,
            "host_key": {"type": KEY[0], "sha256": hashlib.sha256(KEY[1]).hexdigest()},
            "probes": {"ver": hashlib.sha256(VER.encode()).hexdigest(),
                       "hostname": hashlib.sha256(HOSTNAME.encode()).hexdigest()}}
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({
        "schema_version": "simplwin.target-policy/v1", "target_id": "example/bench", "target_profile": "example/cp4n",
        "endpoint": {"host": "fixture.invalid", "port": 22},
        "identity_sha256": hashlib.sha256(canonical_json(core)).hexdigest(), "classification": "lab",
        "allowed_slots": [1], "transactional_deploy": True, "runtime_truth_table_required": False, **change}))
    return path


def _deploy(tmp_path, device, **options):
    archive, result = _archive(tmp_path)
    plan = cpz.plan_cpz_deploy(_policy(tmp_path), archive, result, 1, tmp_path / "saved")
    factory = RecordingFactory(lambda: device)
    report = cpz.deploy_cpz(plan, lease_dir=tmp_path, transport_factory=factory, start_timeout=5, **options)
    assert factory.calls == 1 and report["logins"] == 1
    return report


def test_a_started_program_is_committed_with_its_console_and_error_log_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(cpz, "START_GRACE_SECONDS", 0.1)
    device = Processor()
    report = _deploy(tmp_path, device, expect_console="EXAMPLE started")

    assert (report["state"], report["success"], report["slot_changed"]) == ("committed", True, True)
    assert report["gates"]["initialization_events"] == ["initializing", "initialized"]
    assert report["gates"]["registered_as"] == "Example" and report["gates"]["preserved_files"] == 1
    assert report["gates"]["error_log_read_whole"] is True
    assert "EXAMPLE started" in report["console_lines"]
    assert [entry["index"] for entry in report["error_log_new"]] == [3]
    assert set(device.files) == {"Example.dll", "Example.pdb", "SimplSharpPro.exe", "ProgramInfo.config"}
    assert "progregister -P:1 -C:Example" in device.sent and "progload -P:1" not in device.sent

    restored = cpz.restore_cpz_slot(_policy(tmp_path), tmp_path / "saved", 1, lease_dir=tmp_path,
                                    transport_factory=RecordingFactory(lambda: device))
    assert (restored["state"], restored["restore"]["passed"]) == ("restored", True)
    assert device.files == LEFTOVER and device.folders == {"hashFile.hash": []} and not device.registered


@pytest.mark.parametrize(("device", "options", "code"), [
    (lambda: Processor(starts=False), {}, "CPZ-START"),
    (lambda: Processor(log_failure=True), {}, "CPZ-START"),
    (lambda: Processor(), {"expect_console": "a line it never prints"}, "CPZ-START"),
    (lambda: Processor(log_cut="after-start"), {}, "CPZ-ERROR-LOG"),
])
def test_a_program_that_does_not_start_is_taken_out_and_the_slot_put_back(tmp_path, monkeypatch, device, options, code):
    monkeypatch.setattr(cpz, "START_GRACE_SECONDS", 0.1)
    device = device()
    report = _deploy(tmp_path, device, **options)

    assert (report["state"], report["reason_code"], report["slot_changed"]) == ("rolled_back", code, False)
    assert report["rollback"]["passed"] and report["success"] is False
    assert device.files == LEFTOVER and device.folders == {"hashFile.hash": []} and not device.registered


def test_an_incomplete_initial_log_refuses_before_writing(tmp_path, monkeypatch):
    monkeypatch.setattr(cpz, "START_GRACE_SECONDS", 0.1)
    report = _deploy(tmp_path, Processor(log_cut="always"))

    assert (report["state"], report["slot_changed"]) == ("refused", False)
    assert report["gates"]["error_log_read_whole"] is False


@pytest.mark.parametrize(("device", "code"), [
    (lambda: Processor(registered="Incumbent"), "CPZ-SLOT-REGISTERED"),
    (lambda: Processor(running=True), "CPZ-SLOT-REGISTERED"),
    (lambda: Processor(shells=2), "CPZ-CONSOLE-SHARED"),
    (lambda: Processor(folder_files=["kept"]), "CPZ-SLOT-DIRECTORY"),
])
def test_a_slot_that_cannot_be_put_back_is_refused_before_any_write(tmp_path, device, code):
    device = device()
    before = (dict(device.files), device.registered, device.name)
    report = _deploy(tmp_path, device)

    assert (report["state"], report["reason_code"], report["slot_changed"]) == ("refused", code, False)
    assert (device.files, device.registered, device.name) == before
    assert not any(command.startswith(("progreset", "stopprogram", "progregister -P")) for command in device.sent)


def test_a_unit_that_is_not_the_policys_is_refused(tmp_path):
    archive, result = _archive(tmp_path)
    plan = cpz.plan_cpz_deploy(_policy(tmp_path, identity_sha256="0" * 64), archive, result, 1, tmp_path / "saved")
    device = Processor()
    report = cpz.deploy_cpz(plan, lease_dir=tmp_path, transport_factory=RecordingFactory(lambda: device))
    assert (report["state"], report["reason_code"]) == ("refused", "CPZ-TARGET-BINDING") and device.files == LEFTOVER


def test_the_plan_binds_the_archive_to_its_build_result_policy_and_slot(tmp_path):
    archive, result = _archive(tmp_path)
    policy = _policy(tmp_path)
    plan = cpz.plan_cpz_deploy(policy, archive, result, 1, tmp_path / "saved")
    assert plan.report()["candidate"]["entry_point"] == "Example" and plan.report()["candidate"]["members"] == 4

    with pytest.raises(cpz.CpzDeployError, match="CPZ-SLOT"):
        cpz.plan_cpz_deploy(policy, archive, result, 2, tmp_path / "saved")
    result.write_text(json.dumps({"success": True, "result_kind": "cpz_packaged", "artifacts": []}))
    with pytest.raises(cpz.CpzDeployError, match="CPZ-BUILD-RESULT"):
        cpz.plan_cpz_deploy(policy, archive, result, 1, tmp_path / "saved")
    (tmp_path / "used").mkdir()
    (tmp_path / "used" / "file").write_text("x")
    archive, result = _archive(tmp_path)
    with pytest.raises(cpz.CpzDeployError, match="CPZ-PRESERVE"):
        cpz.plan_cpz_deploy(policy, archive, result, 1, tmp_path / "used")


@pytest.mark.parametrize("change", [
    {"SimplSharpPro.exe": None}, {"Example.dll": None}, {"ProgramInfo.config": b"<ProgramInfo/>"}, {"sub/Nested.dll": b"x"},
])
def test_an_archive_that_is_not_a_flat_program_is_refused(tmp_path, change):
    archive, _ = _archive(tmp_path, **change)
    with pytest.raises(cpz.CpzDeployError, match="CPZ-ARCHIVE"):
        cpz.read_archive(archive)


def test_a_restore_refuses_a_slot_that_no_longer_holds_the_deployment(tmp_path, monkeypatch):
    monkeypatch.setattr(cpz, "START_GRACE_SECONDS", 0.1)
    device = Processor()
    assert _deploy(tmp_path, device)["state"] == "committed"
    device.name = "SomethingElse"
    report = cpz.restore_cpz_slot(_policy(tmp_path), tmp_path / "saved", 1, lease_dir=tmp_path,
                                  transport_factory=RecordingFactory(lambda: device))
    assert (report["state"], report["reason_code"]) == ("refused", "CPZ-RESTORE-BINDING") and device.registered


def _restore(tmp_path, device):
    return cpz.restore_cpz_slot(tmp_path / "policy.json", tmp_path / "saved", 1, lease_dir=tmp_path,
                                transport_factory=RecordingFactory(lambda: device))


@pytest.mark.parametrize("change", ("binary", "extra", "missing", "directory", "metadata", "console"))
def test_restore_requires_the_complete_deployment(tmp_path, monkeypatch, change):
    monkeypatch.setattr(cpz, "START_GRACE_SECONDS", 0.01)
    device = Processor()
    assert _deploy(tmp_path, device)["state"] == "committed"
    if change == "binary":
        device.files["Example.dll"] = b"new version"
    elif change == "extra":
        device.files["notes.txt"] = b"keep"
    elif change == "missing":
        del device.files["Example.pdb"]
    elif change == "directory":
        device.folders["data"] = ["keep"]
    elif change == "metadata":
        device.folders["hashFile.hash"].append("new")
    else:
        device.shells = 2
    before = dict(device.files)
    report = _restore(tmp_path, device)
    assert report["state"] == "refused"
    assert device.registered and device.files == before and "stopprogram -P:1" not in device.sent


def test_restore_binds_policy_bytes_before_contact(tmp_path, monkeypatch):
    monkeypatch.setattr(cpz, "START_GRACE_SECONDS", 0.01)
    device = Processor()
    assert _deploy(tmp_path, device)["state"] == "committed"
    _policy(tmp_path, target_profile="different")
    with pytest.raises(cpz.CpzDeployError, match="CPZ-PRESERVE"):
        _restore(tmp_path, device)
    assert device.registered


@pytest.mark.parametrize("command", ("progregister", "taskstat"))
def test_incomplete_listing_refuses_before_touching_the_slot(tmp_path, monkeypatch, command):
    monkeypatch.setattr(cpz, "START_GRACE_SECONDS", 0.01)

    class Incomplete(Processor):
        def _answer(self, request):
            if request == command and not self.registered:
                return "Response unavailable"
            return super()._answer(request)

    device = Incomplete()
    result = _deploy(tmp_path, device)
    assert result["state"] == "refused"
    assert device.files == LEFTOVER and not device.registered


@pytest.mark.parametrize("stuck", ("registered", "running", "unknown", "new_file"))
def test_restore_never_clears_a_slot_that_did_not_stop_cleanly(tmp_path, monkeypatch, stuck):
    monkeypatch.setattr(cpz, "START_GRACE_SECONDS", 0.01)

    class Stuck(Processor):
        def _answer(self, request):
            if request == "progregister -P:1 -U":
                if stuck == "registered":
                    return "Still registered"
                if stuck == "new_file":
                    self.files["late.txt"] = b"keep"
                self.running = stuck == "running"
            if request == "taskstat" and self.reset and not self.registered and stuck == "unknown":
                return "Response unavailable"
            return super()._answer(request)

    device = Stuck()
    assert _deploy(tmp_path, device)["state"] == "committed"
    assert _restore(tmp_path, device)["state"] == "restore_failed"
    assert device.files["Example.dll"] == b"MZ program"
    if stuck == "new_file":
        assert device.files["late.txt"] == b"keep"


def test_bad_archive_after_planning_is_refused_before_changes(tmp_path, monkeypatch):
    plan = cpz.plan_cpz_deploy(_policy(tmp_path), *_archive(tmp_path), 1, tmp_path / "saved")
    device = Processor()
    plan.archive.write_bytes(b"no longer an archive")
    result = cpz.deploy_cpz(plan, lease_dir=tmp_path, transport_factory=RecordingFactory(lambda: device))
    assert result["state"] == "refused" and device.files == LEFTOVER and not device.registered


def test_desynchronized_console_preserves_files_and_reports_recovery_failure(tmp_path):
    class Interrupted(Processor):
        def _answer(self, request):
            if request == "progreset -P:1":
                raise RuntimeError("unavailable")
            return super()._answer(request)

    device = Interrupted()
    result = _deploy(tmp_path, device)
    assert result["state"] == "rollback_failed"
    assert device.sent[-1] == "progreset -P:1"
    assert not result["rollback"]["attempted"]
    assert (tmp_path / "saved" / "old.bin").read_bytes() == LEFTOVER["old.bin"]
    assert device.registered and device.files["Example.dll"] == b"MZ program"


def test_unexpected_local_failure_restores_from_preserve(tmp_path, monkeypatch):
    def unavailable(*args, **kwargs):
        raise RuntimeError("unavailable")

    monkeypatch.setattr(cpz.SlotSession, "reset", unavailable)
    device = Processor()
    result = _deploy(tmp_path, device)
    assert result["state"] == "rolled_back"
    assert device.files == LEFTOVER and not device.registered


def test_cpz_cannot_skip_required_truth_table(tmp_path):
    with pytest.raises(cpz.CpzDeployError, match="CPZ-POLICY"):
        cpz.plan_cpz_deploy(_policy(tmp_path, runtime_truth_table_required=True),
                            *_archive(tmp_path), 1, tmp_path / "saved")
