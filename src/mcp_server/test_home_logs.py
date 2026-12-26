from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import stat
from types import SimpleNamespace

import paramiko
import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client

from mcp_server import access
from mcp_server.access import context
from mcp_server.access.cli import _target
from mcp_server.access.tokens import Principal
import mcp_server.simpl_mcp as server
from simplwin_session import transports

HOST = "192.0.2.10"
SECRET = secrets.token_hex(12)
LINE = b"L:01 [18:20:00]: Visible|Information| ScheduledEvent|7|Sunset|Unassigned|EventTriggered\r\n"
NAME = "2026-12-22.log"


def principal(*, operations=("read", "field-live"), targets=None, corpus=("*",), namespace="field-operator"):
    grant = access.build_grant(
        subject=namespace, audience="simplwin-mcp", operations=operations,
        targets=targets if targets is not None else [{"host": HOST, "slots": [], "home_logs": True}],
        corpus=list(corpus), output_namespace=namespace,
    )
    return Principal(token_id="1" * 32, grant=grant, expires_utc="2030-01-01T00:00:00Z")


@pytest.fixture
def as_caller():
    tokens = []

    def bind(**options):
        tokens.append(context.bind(principal(**options))[1])

    yield bind
    for token in reversed(tokens):
        context.unbind(token)


class Stream:
    def __init__(self, info, data):
        self.info, self.data = info, data

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def stat(self):
        return self.info

    def seek(self, position):
        self.data = self.data[position:]

    def read(self, size):
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


class Sftp:
    data = LINE

    @property
    def info(self):
        return SimpleNamespace(filename=NAME, st_mode=stat.S_IFREG | 0o644, st_size=len(self.data), st_mtime=1_800_000_000)

    def lstat(self, path):
        return self.info if path.endswith(NAME) else SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)

    def listdir_iter(self, path, *, read_aheads):
        assert read_aheads == 1
        return [self.info]

    def open(self, path, mode):
        assert (path, mode) == (f"/rm/SeawolfDiagnostic/{NAME}", "rb")
        return Stream(self.info, self.data)

    def close(self):
        return None


@pytest.fixture
def field(tmp_path, monkeypatch):
    known = tmp_path / "known_hosts"
    known.touch(mode=0o600)
    (tmp_path / "output").mkdir()
    (tmp_path / "programs").mkdir()
    for name, value in {
        "SIMPLWIN_FIELD_ENABLED": "1", "SIMPLWIN_FIELD_KNOWN_HOSTS": str(known),
        "SIMPLWIN_FIELD_ALLOW_DIRECT": "1", "SIMPLWIN_FIELD_HOSTS": HOST,
        "SIMPLWIN_SESSION_LEASE_DIR": str(tmp_path / "leases"),
    }.items():
        monkeypatch.setenv(name, value)
    for name in ("SIMPLWIN_FIELD_PROXY", "SIMPLWIN_FIELD_NODES", "SIMPLWIN_TARGET_ROUTES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(server, "OUTPUT_ROOT", tmp_path / "output")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", (tmp_path / "programs").resolve())
    monkeypatch.setattr(server, "TARGET_POLICIES", ())
    monkeypatch.setattr(server, "CRESTRON_USER", "operator")
    monkeypatch.setattr(server, "CRESTRON_PASS", SECRET)
    logins = []

    def connect(host, port, **options):
        logins.append({"host": host, "port": port, **options})
        return SimpleNamespace(open_sftp=lambda timeout=None: Sftp(), close=lambda: None)

    monkeypatch.setattr(transports, "connect_field_file_client", connect)
    return SimpleNamespace(root=tmp_path, known=known, logins=logins)


def test_tools_are_classified_and_offered_to_a_field_caller():
    assert {"home_log_read", "field_home_log"} <= server.FIELD_ONLY_TOOLS
    offered = access.visible_tools(principal(), ["home_log_read", "field_home_log"])
    assert set(offered) == {"home_log_read", "field_home_log"}

    def allowed(caller, host):
        return access.decide(caller, "field_home_log", {"host": host}, default_slot=1).allowed

    assert allowed(principal(), HOST)
    assert not allowed(principal(), "192.0.2.11")
    assert not allowed(principal(operations=("read",), targets=[]), HOST)
    slot = [{"host": HOST, "slots": [1]}]
    assert not allowed(principal(operations=("read", "bench-live"), targets=slot), HOST)
    assert not allowed(principal(targets=slot), HOST)
    assert not allowed(principal(targets=[{"host": "*", "slots": [1]}]), HOST)
    assert not access.decide(principal(), "field_open", {"host": HOST, "slot": 1}, default_slot=1).allowed


def test_a_home_target_is_explicit_and_does_not_extend_slot_grants():
    home = _target(HOST + ":home-logs")
    assert home == {"host": HOST, "slots": [], "home_logs": True}
    assert _target(HOST + ":1,home-logs") == {**home, "slots": [1]}
    grant = principal(targets=[home]).grant
    assert access.AccessGrant.from_dict(grant.to_dict()) == grant
    assert not grant.permits_target(HOST)
    assert grant.permits_home_logs(HOST)
    for invalid in ({**home, "host": "*"}, {**home, "home_logs": "yes"}, {**home, "home_logs": False}):
        with pytest.raises(access.AccessContractError):
            principal(targets=[invalid])
    with pytest.raises(access.AccessContractError):
        principal(operations=("read",), targets=[home])


def test_refresh_is_a_separate_per_host_permission():
    passive = _target(HOST + ":home-logs")
    explicit = _target(HOST + ":home-logs,home-log-refresh")
    assert explicit == {**passive, "home_log_refresh": True}
    other = {**explicit, "host": "192.0.2.11"}
    caller = principal(targets=[passive, other])
    assert access.AccessGrant.from_dict(caller.grant.to_dict()) == caller.grant
    assert caller.grant.to_dict()["targets"][0] == passive
    assert not caller.grant.permits_target(other["host"])
    for host, value, allowed in ((HOST, True, False), (HOST, False, True), (other["host"], True, True)):
        assert access.decide(caller, "field_home_log", {"host": host, "refresh_log": value},
                             default_slot=1).allowed == allowed
    for bad in (_target(HOST + ":1,home-log-refresh"), {**explicit, "host": "*"},
                {**passive, "home_log_refresh": 1}, {**passive, "home_log_refresh": "true"}):
        with pytest.raises(access.AccessContractError):
            principal(targets=[bad])


def test_mcp_refresh_requires_a_bound_grant_before_connecting(field, as_caller, monkeypatch):
    monkeypatch.setattr(transports, "validated_ssh_factory", lambda *a, **k: pytest.fail("opened console"))
    with pytest.raises(access.AccessDenied):
        server.field_home_log(HOST, refresh_log=True)
    as_caller()
    with pytest.raises(access.AccessDenied):
        server.field_home_log(HOST, refresh_log=True)
    as_caller(targets=[_target(HOST + ":home-logs,home-log-refresh")])
    for bad in ({"list_only": True}, {"dates": ["2026-12-22"]}, {"refresh_log": 1}):
        with pytest.raises(Exception, match="LOG-QUERY-INVALID"):
            server.field_home_log(HOST, **{"refresh_log": True, **bad})
    with pytest.raises(Exception, match="FIELD-HOST-KEY-INVALID"):
        server.field_home_log(HOST, refresh_log=True, accept_host_key="yes")
    assert not field.logins


def test_refresh_uses_the_field_pin_and_one_login_and_saves_only_sftp_data(field, as_caller, monkeypatch):
    from simplwin_home.tests.test_log_refresh import Processor, REQUEST

    processor = Processor(Sftp())
    accepted = "SHA256:" + "q" * 43

    def factory(host, port, **options):
        assert host == HOST and port == 22 and options["route"].kind == "direct"
        assert options["known_hosts"] == field.known and options["password"] == SECRET
        assert options["field_enrollment"] is True and options["field_host_key"] == accepted
        assert options["username"] == "operator" and options["identity_file"] is None
        return processor.connect

    monkeypatch.setattr(transports, "validated_ssh_factory", factory)
    as_caller(targets=[_target(HOST + ":home-logs,home-log-refresh")])
    report = server.field_home_log(HOST, refresh_log=True, accept_host_key=accepted)
    assert report["source"]["refresh_log"] == "acknowledged" and report["total_matches"] == 1
    as_caller()
    replay = server.home_log_read(call_id=report["call_id"])
    assert replay["records"] == report["records"] and replay["source"]["refresh_log"] == "acknowledged"
    assert processor.logins == processor.opens == 1 and processor.sends == [REQUEST] and processor.closed
    assert not field.logins
    assert all(SECRET not in str(r) and "SimplWinLogRead" not in str(r) for r in (report, replay))


def test_connection_instructions_respect_the_two_field_permissions(field, as_caller):
    as_caller()
    report = server.server_connection_info()
    assert report["routes"]["field"]["tools"] == report["field"]["tools"] == ["field_home_log"]
    assert "field_open" not in report["routes"]["field"]["next"]
    as_caller(targets=[{"host": HOST, "slots": [1]}])
    report = server.server_connection_info()
    assert "field_home_log" not in report["routes"]["field"]["tools"]
    assert "field_home_log" not in report["field"]["tools"]
    assert "field_home_log" not in report["routes"]["field"]["next"]
    with pytest.raises(access.AccessDenied):
        server.field_home_log(HOST)
    assert not field.logins


def test_node_routed_capture_preserves_the_missing_day_and_empty_window(field, as_caller, monkeypatch):
    as_caller()
    monkeypatch.setenv("SIMPLWIN_FIELD_PROXY", "127.0.0.1:7213")
    monkeypatch.setenv("SIMPLWIN_FIELD_NODES", "SITE-NODE")
    monkeypatch.delenv("SIMPLWIN_FIELD_ALLOW_DIRECT")
    report = server.field_home_log(
        HOST, node="SITE-NODE", from_date="2026-12-21", to_date="2026-12-22", since="12:00", until="12:30",
    )
    assert report["missing_dates"] == ["2026-12-21"] and not report["complete_read"]
    assert report["records"] == [] and report["total_matches"] == 0
    again = server.home_log_read(call_id=report["call_id"], kinds=["schedule-fired"], since="18:20", until="18:20")
    assert again["missing_dates"] == report["missing_dates"] and again["total_matches"] == 1
    page = server.home_log_read(call_id=report["call_id"], file_name=NAME, limit=1)
    assert page["lines"] == [LINE.decode().strip()] and page["next_offset"] is None
    [login] = field.logins
    assert login["route"].node == "SITE-NODE"


def test_trace_shares_one_read_and_rechecks_the_capture_grant(field, as_caller, monkeypatch):
    header = b"L:01 [18:20:01]: Visible|Information| System|NA|GeneralMessage|[ 9] [Worker] [INFO] "
    data = (
        LINE + header + b'Locations\\5|Den: Do Not Disturb changed to False on Location "Den" (ID #5).\r\n'
        + header + b"Programming\\Engine: 2026-12-22 18:20:01.42 : Signal from CH demo subscribe command fired:\r\n"
        + header + b"Programming\\Engine: Operation = native:fbDoNotDisturb\r\n"
        + header + b"Programming\\Engine: Executed operation 'native:fbSource' on target 'Demo.Player'\r\n"
        + b"L:01 [18:20:01]: Visible|Information| System|RuntimeSubsystem|GeneralMessage|"
        + b"Condition is False for IF ('Den' with current value 'Private' Equal 'On')\r\n"
        + b"L:01 [18:20:01]: Visible|Information| None|Event|GeneralMessage|"
        + b"Triggering event logic for 'Video Endpoint On' on target 'Den'.\r\n"
    )
    monkeypatch.setattr(Sftp, "data", data)
    (field.root / "programs" / NAME).write_bytes(data)
    as_caller()
    report = server.field_home_log(HOST, kinds=["trace"], limit=1)
    assert report["matched_by_kind"] == {
        "room-dnd": 1, "callback": 1, "feedback-ref": 1, "operation-executed": 1, "condition": 1, "event-logic": 1,
    }
    assert report["records"][0]["fields"] == {"room_id": 5, "value": False}
    assert "Den" not in json.dumps(report)
    page = server.home_log_read(call_id=report["call_id"], kinds=["trace"], offset=report["next_offset"])
    saved = server.home_log_read(path=NAME, kinds=["trace"])
    timeline = server.home_log_read(call_id=report["call_id"], kinds=["timeline"])
    assert timeline["records"][0]["kind"] == "schedule-fired"
    assert timeline["records"][1:] == saved["records"] and timeline["trace"]["caller"] is None
    assert report["records"] + page["records"] == saved["records"]
    assert all(label not in json.dumps(page) for label in ("Den", "Demo.Player", "Private"))
    assert page["records"][-2]["fields"] == {"operator": "Equal", "result": False}
    assert saved["trace"] == report["trace"] == page["trace"]
    as_caller(targets=[{"host": HOST, "slots": [1]}])
    with pytest.raises(access.AccessDenied):
        server.home_log_read(call_id=report["call_id"], kinds=["trace"])
    with pytest.raises(access.AccessDenied):
        server.field_home_log(HOST, kinds=["trace"])
    assert len(field.logins) == 1


def test_field_read_uses_the_server_credential_and_pages_without_another_login(field, as_caller):
    as_caller()
    report = server.field_home_log(HOST)
    assert report["total_matches"] == 1 and report["records"][0]["kind"] == "schedule-fired"
    [login] = field.logins
    assert (login["username"], login["password"], login["known_hosts"]) == ("operator", SECRET, field.known)
    assert login["route"].kind == "direct" and login["field_host_key"] is None
    assert SECRET not in json.dumps(report)
    assert (field.root / "output" / "field-operator" / ("home-logs-" + report["call_id"]) / NAME).is_file()
    again = server.home_log_read(call_id=report["call_id"], kinds=["schedule-fired"])
    assert again["total_matches"] == 1 and len(field.logins) == 1


def test_watch_is_private_to_the_field_caller_and_rechecks_home_access(field, as_caller, monkeypatch):
    from simplwin_home import log_watch

    event = (
        b"L:01 [18:21:00]: Visible|Information| System|RuntimeSubsystem|GeneralMessage|"
        b"Condition is True for IF ('Input' with current value 'Radio' Equal 'Radio')\r\n"
    )
    monkeypatch.setattr(log_watch, "time", SimpleNamespace(monotonic=lambda: 0 if Sftp.data == LINE else 1))
    monkeypatch.setattr(log_watch, "_pause", lambda *_: monkeypatch.setattr(Sftp, "data", LINE + event + event))
    as_caller()
    result = server.field_home_log(HOST, watch_seconds=1, trace_details=True, limit=1)
    assert result["total_matches"] == 2 and result["records"][0]["observed_after_ms"] == 1000
    assert result["records"][0]["fields"]["current_value"] == "Radio"
    call_id = result["call_id"]
    with pytest.raises(ValueError, match="console requires"):
        server.home_log_read(call_id=call_id, console=True)
    private = server.home_log_read(call_id=call_id, trace_details=True, offset=1)
    assert private["watch"] == result["watch"] and private["records"][0]["line"] == 2
    assert "Radio" not in str(server.home_log_read(call_id=call_id, kinds=["trace"]))
    assert "Sunset" not in str(server.home_log_read(call_id=call_id, file_name=NAME))
    as_caller(namespace="other")
    with pytest.raises(ValueError, match="LOG-CAPTURE-NOT-FOUND"):
        server.home_log_read(call_id=call_id, trace_details=True)
    as_caller(targets=[{"host": HOST, "slots": [1]}])
    with pytest.raises(access.AccessDenied):
        server.home_log_read(call_id=call_id, trace_details=True)
    with pytest.raises(access.AccessDenied):
        server.field_home_log(HOST, watch_seconds=1)
    assert len(field.logins) == 1


def test_a_capture_is_bound_to_its_owner_and_target(field, as_caller):
    as_caller()
    capture = server.field_home_log(HOST)["call_id"]
    as_caller(targets=[{"host": HOST, "slots": [1]}])
    with pytest.raises(access.AccessDenied):
        server.home_log_read(call_id=capture, file_name=NAME)
    as_caller(operations=("read",), targets=[])
    with pytest.raises(access.AccessDenied):
        server.home_log_read(call_id=capture)
    as_caller(namespace="someone-else")
    with pytest.raises(ValueError, match="LOG-CAPTURE-NOT-FOUND"):
        server.home_log_read(call_id=capture)
    with pytest.raises(ValueError, match="LOG-CAPTURE-NOT-FOUND"):
        server.home_log_read(call_id=f"../field-operator/{capture}")
    as_caller(targets=[{"host": "192.0.2.11", "slots": [], "home_logs": True}])
    with pytest.raises(access.AccessDenied):
        server.home_log_read(call_id=capture)


def test_denied_and_malformed_requests_never_log_in(field, as_caller, monkeypatch):
    as_caller(targets=[{"host": "192.0.2.11", "slots": [1]}])
    with pytest.raises(access.AccessDenied):
        server.field_home_log(HOST)
    as_caller()
    for options, expected in (
        ({"watch_seconds": True}, "LOG-QUERY-INVALID"),
        ({"watch_seconds": 61}, "LOG-QUERY-INVALID"),
        ({"watch_seconds": 1, "list_only": True}, "LOG-QUERY-INVALID"),
        ({"watch_seconds": 2, "since": "10:00"}, "LOG-QUERY-INVALID"),
        ({"trace_details": "yes"}, "LOG-QUERY-INVALID"),
        ({"since": "23:00", "until": "01:00"}, "LOG-TIME-AMBIGUOUS"),
        ({"node": "other-site"}, "FIELD-NODE-NOT-ALLOWED"),
        ({"accept_host_key": "yes"}, "FIELD-HOST-KEY-INVALID"),
        ({"port": 0}, "FIELD-TARGET-INVALID"),
    ):
        with pytest.raises(Exception, match=expected):
            server.field_home_log(HOST, **options)
    monkeypatch.delenv("SIMPLWIN_FIELD_ENABLED")
    with pytest.raises(Exception, match="FIELD-NOT-CONFIGURED"):
        server.field_home_log(HOST)
    assert field.logins == []


def test_a_target_policy_fixes_the_port_and_route(field, monkeypatch):
    monkeypatch.setattr(server, "TARGET_POLICIES", ("policy",))
    monkeypatch.setattr(server, "_host_policy", lambda host: (None, SimpleNamespace(port=22)))
    with pytest.raises(ValueError, match="policy port"):
        server.field_home_log(HOST, port=2022)
    assert field.logins == []


def test_saved_console_reads_are_limited_to_the_granted_corpus(field, as_caller):
    data = (
        "2026-12-22 12:01:02.005 [ 2] [Worker] [INFO]   Programming\\Engine: "
        "Executed operation 'native:PowerOff' on target 'Demo.Player'\n"
    )
    for job in ("mine", "theirs"):
        folder = field.root / "programs" / job
        folder.mkdir()
        (folder / NAME).write_text(data + SECRET + "\n")
    as_caller(corpus=("mine",))
    result = server.home_log_read(path=f"mine/{NAME}", console=True, trace_details=True)
    assert result["records"][0]["time"] == "12:01:02.005" and SECRET not in str(result)
    assert result["records"][0]["fields"]["target_type"] == "Demo.Player"
    with pytest.raises(access.AccessDenied):
        server.home_log_read(path=f"theirs/{NAME}", console=True)
    assert field.logins == []


def test_saved_logs_are_confined_to_the_granted_corpus(field, as_caller):
    for job in ("mine", "theirs"):
        (field.root / "programs" / job).mkdir()
        (field.root / "programs" / job / NAME).write_bytes(LINE)
    (field.root / NAME).write_bytes(LINE)
    as_caller(corpus=("mine",))
    assert server.home_log_read(path="mine")["total_matches"] == 1
    assert server.home_log_read(path=f"mine/{NAME}")["total_matches"] == 1
    with pytest.raises(access.AccessDenied):
        server.home_log_read(path="theirs")
    with pytest.raises(ValueError, match="escapes programs root"):
        server.home_log_read(path=str(field.root / NAME))
    with pytest.raises(ValueError, match="one of call_id or path"):
        server.home_log_read()
    (field.root / "programs" / "mine" / "2026-12-21.log").symlink_to(field.root / "programs" / "theirs" / NAME)
    with pytest.raises(Exception, match="LOG-FILE-UNSAFE"):
        server.home_log_read(path="mine")
    assert field.logins == []


def test_field_file_client_pins_only_the_confirmed_key(tmp_path, monkeypatch):
    known = tmp_path / "known_hosts"
    known.touch(mode=0o600)
    key = paramiko.RSAKey.generate(1024)
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
    monkeypatch.setattr(
        transports, "ledgered_connect",
        lambda client, host, port, **_: client._policy.missing_host_key(client, host, key),
    )

    def connect(accepted):
        return transports.connect_field_file_client(
            HOST, 22, username="operator", password=SECRET, known_hosts=known, timeout=1.0,
            route=None, field_host_key=accepted,
        )

    with pytest.raises(transports.HostKeyRequired, match="FIELD-HOST-KEY-REQUIRED"):
        connect(None)
    assert known.read_text() == ""
    connect(fingerprint).close()
    assert known.read_text().startswith(f"{HOST} ssh-rsa ")


def test_a_client_receives_the_report_the_refusal_code_and_the_fingerprint(field, monkeypatch):
    async def call(arguments):
        async with Client(server.mcp) as client:
            result = await client.call_tool("field_home_log", {"host": HOST, **arguments}, raise_on_error=False)
            return result.is_error, result.content[0].text

    failed, text = asyncio.run(call({"kinds": ["schedule-fired"]}))
    assert not failed and json.loads(text)["total_matches"] == 1 and SECRET not in text
    failed, text = asyncio.run(call({"since": "23:00", "until": "01:00"}))
    assert failed and "LOG-TIME-AMBIGUOUS" in text
    failed, text = asyncio.run(call({"watch_seconds": True}))
    assert failed and len(field.logins) == 1
    failed, text = asyncio.run(call({"watch_seconds": 1, "trace_details": True}))
    assert not failed and json.loads(text)["watch"]["seconds"] == 1 and json.loads(text)["total_matches"] == 0

    def unknown(*_, **__):
        raise transports.HostKeyRequired("FIELD-HOST-KEY-REQUIRED: SHA256:synthetic")

    monkeypatch.setattr(transports, "connect_field_file_client", unknown)
    failed, text = asyncio.run(call({}))
    assert failed and "SHA256:synthetic" in text
