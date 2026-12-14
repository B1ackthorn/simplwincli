"""A build reads each table input once and stages each SIMPL+ reference once."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from hashlib import sha256
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

from simpl_compiler import splus_managed
from simpl_compiler.dataset.snapshot import IODEV_ROLE, SYMLIB_ROLE, DatasetSnapshot
from simpl_compiler.tests.test_dataset_snapshot import IODEV_BYTES, SYMLIB_BYTES, _complete

ROOT = Path(__file__).resolve().parents[3]


def _overwrite(blob: Path, data: bytes) -> None:
    blob.chmod(stat.S_IRUSR | stat.S_IWUSR)
    blob.write_bytes(data)


def test_dataset_reads_serve_verified_bytes_without_opening_the_blob(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    digest = sha256(SYMLIB_BYTES).hexdigest()
    dataset = DatasetSnapshot(store, snapshot, verified={digest: SYMLIB_BYTES})
    # Same length, different bytes: a blob read would fail its digest, so only the verified bytes can answer.
    swapped = bytearray(SYMLIB_BYTES)
    swapped[-4] ^= 0x20
    _overwrite(store.blob_path(digest), bytes(swapped))

    assert dataset.read_bytes(SYMLIB_ROLE) is SYMLIB_BYTES
    assert dataset.read_bytes(IODEV_ROLE) == IODEV_BYTES


def test_dataset_without_verified_bytes_still_checks_the_blob(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    digest = sha256(SYMLIB_BYTES).hexdigest()
    swapped = bytearray(SYMLIB_BYTES)
    swapped[-4] ^= 0x20
    _overwrite(store.blob_path(digest), bytes(swapped))

    for verified in (None, {digest: SYMLIB_BYTES[:-1]}):
        dataset = DatasetSnapshot(store, snapshot, verified=verified)
        with pytest.raises(ValueError, match="failed verification"):
            dataset.read_bytes(SYMLIB_ROLE)


def _fake_compiler(monkeypatch: pytest.MonkeyPatch, calls: list[list[str]]) -> list[int]:
    toolchain = SimpleNamespace(dotnet_exe=Path("/toolchain/dotnet"), csc_dll=Path("/toolchain/csc.dll"), reference_files=())
    discoveries = []
    monkeypatch.setattr(splus_managed, "discover_open_toolchain", lambda: discoveries.append(1) or toolchain)
    monkeypatch.setattr(splus_managed, "retarget_metadata_version", lambda image: image)
    monkeypatch.setattr(splus_managed, "pad_string_lengths", lambda image: image)

    def run(argv, **_kwargs):
        calls.append(list(argv))
        output = next(item for item in argv if item.startswith("/out:"))[len("/out:"):]
        references = [Path(item[len("/reference:"):]) for item in argv if item.startswith("/reference:")]
        Path(output).write_bytes(b"".join(path.read_bytes() for path in references))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(splus_managed.subprocess, "run", run)
    return discoveries


def _references(argv: list[str]) -> list[Path]:
    return [Path(item[len("/reference:"):]) for item in argv if item.startswith("/reference:")]


def test_a_reference_stage_writes_each_file_once_and_ends_with_its_build(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    discoveries = _fake_compiler(monkeypatch, calls)
    references = {"Shared.dll": b"shared", "Other.dll": b"other"}

    with splus_managed.ReferenceStage(), ThreadPoolExecutor(max_workers=1) as pool:
        first = splus_managed.compile_assembly("class A {}", "A", references)
        # A pool thread reaches the build's stage only through the context it was handed.
        second = pool.submit(copy_context().run, splus_managed.compile_assembly, "class B {}", "B", dict(references)).result()
        changed = splus_managed.compile_assembly("class C {}", "C", {"Shared.dll": b"changed"})
        staged = {path for argv in calls for path in _references(argv)}
        assert _references(calls[0]) == _references(calls[1])
        assert all(path.is_file() for path in staged)

    assert first == second == b"sharedother"
    assert changed == b"changed"
    # Same name, different bytes: its own file, beside the first under that name.
    assert len(staged) == 3 and {path.name for path in staged} == {"Shared.dll", "Other.dll"}
    assert not any(path.exists() for path in staged)
    assert len(discoveries) == 1
    splus_managed.compile_assembly("class D {}", "D", references)
    assert not any(path in staged for path in _references(calls[-1]))
    assert len(discoveries) == 2


def test_alternate_references_keep_their_private_copies(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    _fake_compiler(monkeypatch, calls)

    with splus_managed.ReferenceStage() as stage:
        with pytest.raises(splus_managed.ReferenceSelectionError, match="different assemblies"):
            splus_managed.compile_assembly("class A {}", "A", {"Pool.dll": b"first"},
                                           alternate_references=[("Pool.dll", b"second")])
        shared = stage.path("Pool.dll", b"first")

    assert len(calls) == 2
    assert all(shared not in _references(argv) for argv in calls)


def test_a_build_loads_no_network_module() -> None:
    probe = (
        "import sys, simplwin_cli, simpl_compiler.product_cli, simpl_compiler.project_build\n"
        "print(sorted(m for m in ('ssl', 'http.client', 'urllib.request', 'email', 'simplwin_assets.mirror',"
        " 'simplwin_assets.sources', 'simplwin_assets.updates', 'simplwin_assets.scheduler') if m in sys.modules))\n"
    )
    found = subprocess.run([sys.executable, "-c", probe], cwd=ROOT / "src", capture_output=True, text=True, check=True,
                           env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    assert found.stdout.strip() == "[]"
