from concurrent.futures import ThreadPoolExecutor
import json
import multiprocessing
import os
import threading
import time

import pytest

from mcp_server.access import audit
from simplwin_fsio import create_exclusive
from mcp_server.access.errors import AccessContractError


posix_sink = pytest.mark.skipif(os.name != "posix", reason="POSIX audit sink controls")


def append(log, identifier):
    return log.append(
        principal=None, decision=None,
        request={"tool": "read_program", "client": identifier},
        touched={}, outcome={"status": "completed"},
    )


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def _writer(path, worker, start, result, count):
    log = audit.AccessAuditLog(path)
    start.wait(timeout=15)
    accepted = []
    for index in range(count):
        record = append(log, f"{worker}:{index}")
        accepted.append((record["request"]["client"], record["sequence"]))
    result.send(accepted)
    result.close()


def _finish(process):
    process.join(timeout=15)
    if process.is_alive():
        process.terminate()
        process.join(timeout=5)
        pytest.fail("synthetic audit process did not exit")


def _crash(path, stage, accepted):
    log = audit.AccessAuditLog(path)
    write_all = audit._write_all

    def interrupted_write(descriptor, encoded):
        if stage == "before":
            os._exit(71)
        if stage == "partial":
            os.write(descriptor, encoded[:len(encoded) // 2])
            os.fsync(descriptor)
            os._exit(72)
        write_all(descriptor, encoded)
        os.fsync(descriptor)
        os._exit(73)

    if stage != "accepted":
        audit._write_all = interrupted_write
    record = append(log, "crash-writer")
    accepted.send(record["sequence"])
    accepted.close()
    os._exit(74)


def _paused_writer(path, ready, resume):
    log = audit.AccessAuditLog(path)
    write_all = audit._write_all

    def paused_write(descriptor, encoded):
        middle = len(encoded) // 2
        write_all(descriptor, encoded[:middle])
        ready.set()
        if not resume.wait(timeout=15):
            os._exit(75)
        write_all(descriptor, encoded[middle:])

    audit._write_all = paused_write
    append(log, "paused-writer")


@posix_sink
def test_instances_created_before_any_write_share_one_tail(tmp_path):
    path = tmp_path / "audit.jsonl"
    left, right = audit.AccessAuditLog(path), audit.AccessAuditLog(path)
    assert not path.exists()
    accepted = [append(left, "left"), append(right, "right"), append(left, "left-again")]
    assert [item["sequence"] for item in accepted] == [1, 2, 3]
    assert audit.verify_chain(path) == 3


@posix_sink
@pytest.mark.parametrize("shared_instance", (False, True))
def test_threads_cannot_interleave_partial_writes(tmp_path, monkeypatch, shared_instance):
    path = tmp_path / "audit.jsonl"
    shared = audit.AccessAuditLog(path)
    writers, count = 6, 6
    barrier = threading.Barrier(writers)
    write_all = audit._write_all

    def split_write(descriptor, encoded):
        middle = len(encoded) // 2
        write_all(descriptor, encoded[:middle])
        time.sleep(0.001)
        write_all(descriptor, encoded[middle:])

    monkeypatch.setattr(audit, "_write_all", split_write)

    def worker(index):
        log = shared if shared_instance else audit.AccessAuditLog(path)
        barrier.wait(timeout=10)
        return [append(log, f"{index}:{number}")["sequence"] for number in range(count)]

    with ThreadPoolExecutor(max_workers=writers) as pool:
        accepted = [sequence for group in pool.map(worker, range(writers)) for sequence in group]
    assert sorted(accepted) == list(range(1, writers * count + 1))
    assert audit.verify_chain(path) == writers * count
    assert len({record["request"]["client"] for record in rows(path)}) == writers * count


@posix_sink
@pytest.mark.parametrize("aliases", (False, True))
def test_independent_processes_and_restart_preserve_every_accepted_record(tmp_path, aliases):
    path = tmp_path / "audit.jsonl"
    append(audit.AccessAuditLog(path), "seed")
    other = tmp_path / "alias.jsonl"
    if aliases:
        os.link(path, other)
    context = multiprocessing.get_context("spawn")
    writers, count = 4, 12
    start = context.Barrier(writers)
    processes, readers = [], []
    try:
        for worker in range(writers):
            reader, sender = context.Pipe(duplex=False)
            source = other if aliases and worker % 2 else path
            process = context.Process(target=_writer, args=(str(source), worker, start, sender, count))
            process.start()
            sender.close()
            processes.append(process)
            readers.append(reader)
        accepted = []
        for reader in readers:
            assert reader.poll(15), "writer did not acknowledge its records"
            accepted.extend(reader.recv())
        for process in processes:
            _finish(process)
            assert process.exitcode == 0
        assert audit.verify_chain(path) == 1 + writers * count
        persisted = {(record["request"]["client"], record["sequence"]) for record in rows(path)}
        assert len(persisted) == 1 + len(accepted)
        assert set(accepted) <= persisted
        assert sorted(sequence for _, sequence in accepted) == list(range(2, 2 + writers * count))
        reader, sender = context.Pipe(duplex=False)
        restart_barrier = context.Barrier(1)
        restarted = context.Process(target=_writer, args=(str(path), "restart", restart_barrier, sender, 2))
        restarted.start()
        sender.close()
        processes.append(restarted)
        readers.append(reader)
        assert reader.poll(15)
        restarted_accepted = reader.recv()
        _finish(restarted)
        assert restarted.exitcode == 0
        assert restarted_accepted[0][1] == 2 + writers * count
        assert audit.verify_chain(path) == 3 + writers * count
    finally:
        for reader in readers:
            reader.close()
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)


@pytest.mark.parametrize("stage,extra", (("before", 0), ("complete", 1), ("accepted", 1)))
@posix_sink
def test_process_crash_releases_lock_without_losing_accepted_records(tmp_path, stage, extra):
    path = tmp_path / "audit.jsonl"
    log = audit.AccessAuditLog(path)
    for number in range(2):
        append(log, f"seed:{number}")
    before = path.read_bytes()
    context = multiprocessing.get_context("spawn")
    reader, sender = context.Pipe(duplex=False)
    process = context.Process(target=_crash, args=(str(path), stage, sender))
    process.start()
    sender.close()
    _finish(process)
    assert process.exitcode == {"before": 71, "complete": 73, "accepted": 74}[stage]
    if stage == "accepted":
        assert reader.poll(2)
        assert reader.recv() == 3
    reader.close()
    assert path.read_bytes().startswith(before)
    assert audit.verify_chain(path) == 2 + extra
    assert append(audit.AccessAuditLog(path), "restart")["sequence"] == 3 + extra
    assert audit.verify_chain(path) == 3 + extra


@posix_sink
def test_crash_leaves_partial_record_intact_and_all_readers_and_writers_refuse(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = audit.AccessAuditLog(path)
    append(log, "accepted")
    accepted_bytes = path.read_bytes()
    context = multiprocessing.get_context("spawn")
    reader, sender = context.Pipe(duplex=False)
    process = context.Process(target=_crash, args=(str(path), "partial", sender))
    process.start()
    sender.close()
    _finish(process)
    reader.close()
    assert process.exitcode == 72
    interrupted = path.read_bytes()
    assert interrupted.startswith(accepted_bytes)
    assert not interrupted.endswith(b"\n")
    for operation in (lambda: audit.verify_chain(path), lambda: audit.AccessAuditLog(path), lambda: append(log, "refused")):
        with pytest.raises(AccessContractError, match="incomplete"):
            operation()
        assert path.read_bytes() == interrupted


@posix_sink
def test_verification_waits_for_a_writer_holding_a_partial_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    append(audit.AccessAuditLog(path), "seed")
    context = multiprocessing.get_context("spawn")
    ready, resume = context.Event(), context.Event()
    process = context.Process(target=_paused_writer, args=(str(path), ready, resume))
    process.start()
    try:
        assert ready.wait(timeout=10)
        entered = threading.Event()

        def verify():
            entered.set()
            return audit.verify_chain(path)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(verify)
            try:
                assert entered.wait(timeout=5)
                time.sleep(0.05)
                assert not future.done()
            finally:
                resume.set()
            assert future.result(timeout=10) == 2
        _finish(process)
        assert process.exitcode == 0
    finally:
        resume.set()
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)


@posix_sink
def test_existing_single_writer_bytes_keep_their_original_digest(tmp_path):
    path = tmp_path / "audit.jsonl"
    legacy = {
        "schema_version": "simplwin.mcp-access-audit/v1", "sequence": 1,
        "emitted_utc": "2026-01-01T00:00:00Z", "previous_sha256": "0" * 64,
        "identity": {"handle": None, "subject": None, "audience": None},
        "request": {"tool": "read_program", "client": "legacy Café"},
        "decision": {"allowed": None, "reason": "not-applicable"},
        "touched": {}, "outcome": {"status": "completed"},
        "event_sha256": "0424e3bedd0652c02f1958782687938ec23833c50bd0b7a61575d27ecac92390",
    }
    original = (json.dumps(legacy, sort_keys=True) + "\n").encode()
    create_exclusive(path, original)
    assert audit.verify_chain(path) == 1
    written = append(audit.AccessAuditLog(path), "new")
    assert written["sequence"] == 2
    assert written["previous_sha256"] == legacy["event_sha256"]
    assert path.read_bytes().startswith(original)
    assert audit.verify_chain(path) == 2


@posix_sink
@pytest.mark.parametrize("damage", (
    "edited", "deleted-middle", "reordered", "wrong-previous", "extra-field",
    "missing-digest", "wrong-schema", "boolean-sequence", "float-sequence",
    "duplicate-key", "duplicate-nested-key", "invalid-utf8", "blank-line",
    "complete-without-newline", "partial", "array", "non-json-number",
))
def test_tampered_and_ambiguous_logs_refuse_without_extending_or_echoing(tmp_path, damage):
    path = tmp_path / "audit.jsonl"
    log = audit.AccessAuditLog(path)
    for number in range(3):
        append(log, f"record:{number}")
    records = rows(path)
    if damage == "edited":
        records[0]["request"]["client"] = "example-credential-sentinel"
    elif damage == "deleted-middle":
        records.pop(1)
    elif damage == "reordered":
        records[0], records[1] = records[1], records[0]
    elif damage == "wrong-previous":
        records[1]["previous_sha256"] = "f" * 64
    elif damage == "extra-field":
        records[0]["private-path-sentinel"] = "credential-sentinel"
    elif damage == "missing-digest":
        records[0].pop("event_sha256")
    elif damage in {"wrong-schema", "boolean-sequence", "float-sequence"}:
        key, value = {
            "wrong-schema": ("schema_version", "unknown"),
            "boolean-sequence": ("sequence", True),
            "float-sequence": ("sequence", 1.0),
        }[damage]
        records[0][key] = value
        records[0]["event_sha256"] = audit.event_digest({key: value for key, value in records[0].items() if key != "event_sha256"})
    damaged = b"".join((json.dumps(record) + "\n").encode() for record in records)
    if damage == "duplicate-key":
        damaged = damaged.replace(b'"sequence": 1', b'"sequence": 99, "sequence": 1', 1)
    elif damage == "duplicate-nested-key":
        damaged = damaged.replace(b'"tool": "read_program"', b'"tool": "credential-sentinel", "tool": "read_program"', 1)
    elif damage == "invalid-utf8":
        damaged += b"\xff\n"
    elif damage == "blank-line":
        damaged += b"\n"
    elif damage == "complete-without-newline":
        damaged = damaged[:-1]
    elif damage == "partial":
        damaged += b'{"private-path-sentinel": "example-credential-sentinel'
    elif damage == "array":
        damaged += b"[]\n"
    elif damage == "non-json-number":
        damaged = damaged.replace(b'"client": "record:0"', b'"client": NaN', 1)
    path.write_bytes(damaged)
    for operation in (lambda: audit.verify_chain(path), lambda: audit.AccessAuditLog(path), lambda: append(log, "refused")):
        with pytest.raises(AccessContractError) as refused:
            operation()
        assert "sentinel" not in str(refused.value)
        assert str(tmp_path) not in str(refused.value)
        assert path.read_bytes() == damaged


@pytest.mark.parametrize("failed_sync", ("sync_file", "sync_dir"))
def test_failed_sync_never_acknowledges_or_truncates_a_record(tmp_path, monkeypatch, failed_sync):
    path = tmp_path / "audit.jsonl"
    log = audit.AccessAuditLog(path)
    append(log, "accepted")
    before = path.read_bytes()

    def fail(target):
        raise OSError("/private/path-sentinel example-credential-sentinel")

    with monkeypatch.context() as patch:
        patch.setattr(audit, failed_sync, fail)
        with pytest.raises(AccessContractError, match="^audit append durability is uncertain$"):
            append(log, "unacknowledged")
    assert path.read_bytes().startswith(before)
    assert audit.verify_chain(path) == 2
    assert append(audit.AccessAuditLog(path), "after-failure")["sequence"] == 3


@posix_sink
def test_short_os_writes_are_completed_before_acknowledging(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    write = os.write
    monkeypatch.setattr(audit.os, "write", lambda descriptor, data: write(descriptor, data[:7]))
    assert append(audit.AccessAuditLog(path), "short-writes")["sequence"] == 1
    assert audit.verify_chain(path) == 1


@posix_sink
def test_partial_write_failure_is_not_accepted_or_silently_repaired(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    log = audit.AccessAuditLog(path)
    append(log, "accepted")
    before = path.read_bytes()
    write = os.write
    called = False

    def fail(descriptor, data):
        nonlocal called
        if called:
            raise OSError("credential-sentinel")
        called = True
        return write(descriptor, data[:11])

    with monkeypatch.context() as patch:
        patch.setattr(audit.os, "write", fail)
        with pytest.raises(AccessContractError, match="durability is uncertain"):
            append(log, "unacknowledged")
    assert path.read_bytes().startswith(before)
    interrupted = path.read_bytes()
    with pytest.raises(AccessContractError, match="incomplete"):
        append(log, "refused")
    assert path.read_bytes() == interrupted


@posix_sink
@pytest.mark.parametrize("kind", ("directory", "symlink", "fifo"))
def test_non_regular_or_symlink_sinks_refuse_without_path_disclosure(tmp_path, kind):
    path = tmp_path / "audit.jsonl"
    if kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        other = tmp_path / "private-path-sentinel"
        other.write_bytes(b"")
        path.symlink_to(other)
    else:
        os.mkfifo(path)
    with pytest.raises(AccessContractError) as refused:
        audit.AccessAuditLog(path)
    assert str(tmp_path) not in str(refused.value)
