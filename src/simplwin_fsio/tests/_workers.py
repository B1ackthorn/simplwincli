from __future__ import annotations

import os
import time
from pathlib import Path

from simplwin_fsio import FileLock, LockTimeout, publish_new, write_atomic


def hold(lock_path: str, ready: str, shared: bool = False) -> None:
    with FileLock(lock_path, shared=shared):
        Path(ready).write_text("held")
        time.sleep(60)


def try_lock(lock_path: str, result: str, shared: bool = False) -> None:
    try:
        with FileLock(lock_path, shared=shared, timeout=0):
            outcome = "acquired"
    except LockTimeout:
        outcome = "timeout"
    Path(result).write_text(outcome)


def count(lock_path: str, counter: str, rounds: int) -> None:
    for _ in range(rounds):
        with FileLock(lock_path):
            path = Path(counter)
            value = int(path.read_text()) if path.exists() else 0
            write_atomic(path, str(value + 1).encode(), durable=False)


def publish(src_dir: str, dst: str, name: str, result_dir: str) -> None:
    src = Path(src_dir) / name
    src.write_text(name)
    try:
        publish_new(src, dst)
        outcome = "won"
    except FileExistsError:
        outcome = "lost"
    (Path(result_dir) / name).write_text(outcome)


def replace_forever(path: str, ready: str) -> None:
    payloads = [bytes([65 + i]) * 4096 for i in range(2)]
    Path(ready).write_text("go")
    i = 0
    while True:
        write_atomic(path, payloads[i % 2], durable=False)
        i += 1


def pid(result: str) -> None:
    Path(result).write_text(str(os.getpid()))
