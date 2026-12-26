from __future__ import annotations

import json
import queue
import stat
from types import SimpleNamespace

import pytest

from simplwin_home import cli, log_fetch, log_watch, logs
from simplwin_home.log_fetch import fetch_logs
from simplwin_home.logs import HomeLogError, build_query, read_saved
from simplwin_home.tests.test_log_watch import NAME, events, simulate
from simplwin_home.tests.test_logs import DAY, NOW, SECRET, FakeSftp, body
from simplwin_home.tests.test_trace import CONDITION, STATE
from simplwin_session import transports

REQUEST = b"pyng ErrorLog List Info -past:1 -include:SimplWinLogRead\r"
ACK = (
    b"Filters=Info\r\nSpecified Filters Only=False\r\nPast Duration=00:01:00\r\n"
    b"Include=SimplWinLogRead\r\nExclude=\r\nPrefer Include=\r\n"
)


class Processor:
    def __init__(self, sftp, response=ACK, action=None):
        self.sftp = sftp
        self.response = response
        self.action = action
        self.sends = []
        self.opens = self.logins = 0
        self.closed = False
        self.inbox = queue.Queue()
        self.inbox.put(b"CP4-R>")

    def connect(self):
        self.logins += 1
        return self

    def open_sftp(self):
        self.opens += 1
        self.sftp.get_channel = lambda: SimpleNamespace(settimeout=lambda seconds: None)
        return self.sftp

    def send(self, data):
        self.sends.append(data)
        if self.action:
            self.action(self.sftp)
        if self.response is None:
            self.inbox.put(b"")
        else:
            self.inbox.put(data + b"\n" + self.response[:14])
            self.inbox.put(self.response[14:] + b"CP4-R>")

    def recv(self, size):
        try:
            return self.inbox.get(timeout=0.01)
        except queue.Empty:
            raise TimeoutError from None

    def close(self):
        self.closed = True
        self.inbox.put(b"")


def request(root, processor, **opts):
    opts.setdefault("query", build_query(trace_details=True))
    return fetch_logs(host="192.0.2.10", port=22, factory=processor.connect, refresh_log=True, lease_dir=root / "leases",
                      capture=root / "capture", secrets=(SECRET,), clock=lambda: NOW, **opts)


def test_one_fixed_request_before_snapshot_and_saved_page(tmp_path):
    def append(sftp):
        sftp.files[NAME] += events(STATE, STATE.replace("Study", SECRET))

    processor = Processor(FakeSftp({NAME: body(*DAY)}), action=append)
    result = request(tmp_path, processor)
    assert processor.logins == processor.opens == 1 and processor.closed and processor.sends == [REQUEST]
    assert result["matched_by_kind"] == {"room-dnd": 1}
    assert result["source"]["refresh_log"] == "acknowledged"
    saved = tmp_path / "capture"
    replay = read_saved([saved], build_query(trace_details=True), now=NOW)
    assert replay["source"]["refresh_log"] == "acknowledged" and replay["records"] == result["records"]
    assert all(SECRET not in p.read_text() and "SimplWinLogRead" not in p.read_text() for p in saved.iterdir())
    assert SECRET not in json.dumps(result)


def test_refresh_metadata_must_belong_to_the_current_log(tmp_path):
    request(tmp_path, Processor(FakeSftp({NAME: events(STATE)})))
    capture = tmp_path / "capture"
    manifest = capture / logs.CAPTURE_FILE
    meta = json.loads(manifest.read_text())
    archive = "Log-2026-01-02.bac"
    (capture / NAME).rename(capture / archive)
    meta["files"][0]["name"] = archive
    manifest.write_text(json.dumps(meta))
    with pytest.raises(HomeLogError, match="LOG-CAPTURE-INVALID"):
        read_saved([capture], build_query(), now=NOW)


def test_watch_refreshes_only_before_final_sample_and_replays(tmp_path, monkeypatch):
    sftp = FakeSftp({NAME: body(*DAY)})
    simulate(monkeypatch, sftp, [events(CONDITION), b"", b""])
    stream = []

    def append(sftp):
        assert [r["type"] for r in stream] == ["ready", "record"]
        assert log_watch.time.monotonic() == 3
        sftp.files[NAME] += events(STATE)

    processor = Processor(sftp, action=append)
    result = request(tmp_path, processor, watch_seconds=3, emit=stream.append)
    assert result["watch"]["refresh_after_ms"] == 3000 and result["watch"]["batches"] == 2
    assert [r["observed_after_ms"] for r in result["records"]] == [1000, 3000]
    assert [row["record"] for row in stream[1:]] == result["records"]
    assert processor.logins == processor.opens == 1 and processor.closed and processor.sends == [REQUEST]
    saved = tmp_path / "capture"
    replay = read_saved([saved], build_query(trace_details=True, offset=1), now=NOW)
    assert replay["watch"] == result["watch"] and replay["records"] == result["records"][1:]
    assert replay["source"]["refresh_log"] == "acknowledged"
    meta = saved / logs.CAPTURE_FILE
    valid = json.loads(meta.read_text())
    for bad in (None, True, 2999, 3001):
        meta.write_text(json.dumps({**valid, "watch": {**valid["watch"], "refresh_after_ms": bad}}))
        with pytest.raises(HomeLogError, match="LOG-CAPTURE-INVALID"):
            read_saved([saved], build_query(), now=NOW)
    for bad in (False, "acknowledged", 1):
        meta.write_text(json.dumps({**valid, "refresh_log": bad}))
        with pytest.raises(HomeLogError, match="LOG-CAPTURE-INVALID"):
            read_saved([saved], build_query(), now=NOW)


@pytest.mark.parametrize("final_delay, observed_ms", [(1.25, 3500), (0.0002, 2250)])
def test_refresh_after_a_read_crosses_the_end_of_the_watch(tmp_path, monkeypatch, final_delay, observed_ms):
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(log_watch, "time", SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(log_watch, "_pause", lambda _, delta: setattr(clock, "now", clock.now + delta))
    original = log_watch._sample

    def lag(*args):
        result = original(*args)
        if clock.now:
            clock.now += 1.25 if clock.now == 1 else final_delay
        return result

    monkeypatch.setattr(log_watch, "_sample", lag)
    sftp = FakeSftp({NAME: b""})
    processor = Processor(sftp, action=lambda s: s.files.update({NAME: events(STATE)}))
    result = request(tmp_path, processor, watch_seconds=2)
    assert result["watch"]["refresh_after_ms"] == 2250 and processor.sends == [REQUEST]
    assert result["records"][0]["observed_after_ms"] == observed_ms
    replay = read_saved([tmp_path / "capture"], build_query(trace_details=True), now=NOW)
    assert replay["watch"] == result["watch"] and replay["records"] == result["records"]


@pytest.mark.parametrize("reply", [b"", b"OK\r\n", ACK[:-20] + b"\r\n", ACK.replace(b"01:00", b"02:00"),
                                   ACK + SECRET.encode() + b"\r\n", None],
                         ids=["empty", "unexpected", "incomplete", "stale", "extra-output", "disconnect"])
def test_unconfirmed_or_lost_console_never_retries_or_saves(tmp_path, reply):
    processor = Processor(FakeSftp({NAME: events(STATE)}), response=reply)
    expected = "LOG-REFRESH-FAILED" if reply is None else "LOG-REFRESH-UNCONFIRMED"
    with pytest.raises(HomeLogError, match=expected) as err:
        request(tmp_path, processor)
    assert not (tmp_path / "capture").exists() and SECRET not in str(err.value)
    assert processor.logins == 1 and processor.closed and processor.sends == [REQUEST]
    assert processor.sftp.opened == []


def test_missing_prompt_times_out_without_retry_or_capture(tmp_path, monkeypatch):
    from simplwin_session.actor import SessionActor

    run = SessionActor.run_command

    def short_wait(actor, command, *, timeout, record):
        assert timeout == 12 and record is False
        return run(actor, command, timeout=0.1, record=record)

    monkeypatch.setattr(SessionActor, "run_command", short_wait)
    processor = Processor(FakeSftp({NAME: events(STATE)}), response=ACK[:-20])
    with pytest.raises(HomeLogError, match="LOG-REFRESH-FAILED"):
        request(tmp_path, processor)
    assert processor.closed and processor.logins == 1 and processor.sends == [REQUEST]
    assert not (tmp_path / "capture").exists()


@pytest.mark.parametrize("watch", [None, 2])
def test_rotation_during_log_request_stops_before_capture(tmp_path, monkeypatch, watch):
    sftp = FakeSftp({NAME: events(STATE)})
    simulate(monkeypatch, sftp, [b"", b""])

    def rotate(sftp):
        sftp.files["Log-" + NAME[:-4] + ".bac"] = sftp.files.pop(NAME)
        sftp.files["2026-01-03.log"] = events(CONDITION)

    processor = Processor(sftp, action=rotate)
    with pytest.raises(HomeLogError, match="LOG-WATCH-GAP" if watch else "LOG-ROTATED-DURING-READ"):
        request(tmp_path, processor, watch_seconds=watch)
    assert processor.sends == [REQUEST] and processor.closed and not (tmp_path / "capture").exists()


def test_invalid_refresh_is_rejected_before_login(tmp_path):
    for flag, opts in [(1, {}), ("yes", {}), (True, {"list_only": True}), (True, {"dates": ["2026-01-02"]}),
                       (True, {"from_date": "2026-01-01", "to_date": "2026-01-02"}),
                       (True, {"since": "2026-01-02T12:00"}), (True, {"console": True})]:
        query = build_query(**{k: v for k, v in opts.items() if k != "list_only"})
        with pytest.raises(HomeLogError, match="LOG-QUERY-INVALID"):
            fetch_logs(host="192.0.2.10", port=22, factory=lambda: pytest.fail("login"), lease_dir=tmp_path,
                       query=query, list_only=opts.get("list_only", False), refresh_log=flag)


def test_unsafe_file_prevents_the_listing_request(tmp_path):
    processor = Processor(FakeSftp({NAME: events(STATE)}, modes={NAME: stat.S_IFLNK}))
    with pytest.raises(HomeLogError, match="LOG-FILE-UNSAFE"):
        request(tmp_path, processor)
    assert processor.closed and not processor.sends and not (tmp_path / "capture").exists()


def test_deadline_during_file_checks_prevents_the_console_request(tmp_path, monkeypatch):
    sftp = FakeSftp({NAME: events(STATE)})
    processor = Processor(sftp)
    lstat = sftp.lstat
    timer = SimpleNamespace(start=lambda: None, cancel=lambda: None)

    def arm(seconds, expire):
        timer.expire = expire
        return timer

    def check(path):
        if path.endswith(NAME):
            timer.expire()
        return lstat(path)

    monkeypatch.setattr(log_fetch, "threading", SimpleNamespace(Event=log_fetch.threading.Event, Timer=arm))
    sftp.lstat = check
    with pytest.raises(HomeLogError, match="LOG-READ-TIMEOUT"):
        request(tmp_path, processor)
    assert processor.closed and not processor.sends and not (tmp_path / "capture").exists()


def test_lost_session_at_last_read_is_never_reported_as_success(tmp_path, monkeypatch):
    from simplwin_session.actor import SessionActor

    sftp = FakeSftp({NAME: events(STATE)})
    processor = Processor(sftp)
    original = SessionActor.run_command
    observed = []

    def after_request(actor, *args, **kwargs):
        reply = original(actor, *args, **kwargs)
        observed.append(actor)
        return reply

    def on_open(client):
        actor, = observed
        actor._on_disconnect(actor.generation)

    monkeypatch.setattr(SessionActor, "run_command", after_request)
    sftp.rotate = on_open
    with pytest.raises(HomeLogError, match="LOG-REFRESH-FAILED"):
        request(tmp_path, processor)
    assert processor.closed and processor.sends == [REQUEST] and not (tmp_path / "capture").exists()


def test_cli_refresh_keeps_filters_out_of_the_shell(tmp_path, monkeypatch, capsys):
    processor = Processor(FakeSftp({NAME: events(STATE)}))
    trust = tmp_path / "known_hosts"
    trust.write_text("fixture\n")

    def factory(host, port, **args):
        assert args["known_hosts"] == trust and args["password"] == SECRET
        assert args["identity_file"] is None
        return processor.connect

    monkeypatch.setattr(transports, "validated_ssh_factory", factory)
    monkeypatch.setenv("HOME_TEST_SECRET", SECRET)
    assert cli.main([
        "log-fetch", "--host", "192.0.2.10", "--username", "demo", "--credential-ref", "env-dev:HOME_TEST_SECRET",
        "--known-hosts", str(trust), "--lease-dir", str(tmp_path / "leases"), "--refresh-log", "--kind", "trace",
        "--contains", "kitchen | hall",
    ]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["total_matches"] == 0 and result["source"]["refresh_log"] == "acknowledged"
    assert processor.sends == [REQUEST] and processor.closed
