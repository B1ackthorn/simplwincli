from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from release import build_reproducible_wheel as reproducible


def _write_contract(root: Path, value: object) -> Path:
    contract = root / reproducible.EPOCH_PATH
    contract.parent.mkdir(parents=True, exist_ok=True)
    contract.write_text(json.dumps(value), encoding="utf-8")
    return contract


def _valid_contract(epoch: int = 946_684_800) -> dict[str, object]:
    return {
        "schema_version": reproducible.EPOCH_SCHEMA,
        "source_date_epoch": epoch,
    }


def test_load_source_date_epoch_accepts_exact_contract(tmp_path: Path) -> None:
    _write_contract(tmp_path, _valid_contract())
    assert reproducible.load_source_date_epoch(tmp_path) == 946_684_800


@pytest.mark.parametrize(
    "value, message",
    [
        ({"schema_version": reproducible.EPOCH_SCHEMA}, "keys disagree"),
        ({**_valid_contract(), "extra": True}, "keys disagree"),
        ({**_valid_contract(), "schema_version": "wrong"}, "unsupported"),
        ({**_valid_contract(), "source_date_epoch": True}, "supported range"),
        ({**_valid_contract(), "source_date_epoch": reproducible.MIN_EPOCH - 1}, "supported range"),
        ({**_valid_contract(), "source_date_epoch": reproducible.MAX_EPOCH + 1}, "supported range"),
    ],
)
def test_load_source_date_epoch_rejects_invalid_contracts(
    tmp_path: Path, value: object, message: str
) -> None:
    _write_contract(tmp_path, value)
    with pytest.raises(reproducible.ReproducibleWheelError, match=message):
        reproducible.load_source_date_epoch(tmp_path)


def test_load_source_date_epoch_rejects_duplicate_keys(tmp_path: Path) -> None:
    contract = _write_contract(tmp_path, _valid_contract())
    contract.write_text(
        '{"schema_version":"simplwin.release-build-epoch/v1",'
        '"source_date_epoch":946684800,"source_date_epoch":946684801}',
        encoding="utf-8",
    )
    with pytest.raises(reproducible.ReproducibleWheelError, match="duplicate"):
        reproducible.load_source_date_epoch(tmp_path)


def test_load_source_date_epoch_rejects_missing_and_oversized_contract(
    tmp_path: Path,
) -> None:
    with pytest.raises(reproducible.ReproducibleWheelError, match="unavailable"):
        reproducible.load_source_date_epoch(tmp_path)
    contract = _write_contract(tmp_path, _valid_contract())
    contract.write_bytes(b"{" + b" " * reproducible.MAX_EPOCH_FILE_BYTES + b"}")
    with pytest.raises(reproducible.ReproducibleWheelError, match="oversized"):
        reproducible.load_source_date_epoch(tmp_path)


def test_load_source_date_epoch_rejects_symlink_contract(tmp_path: Path) -> None:
    target = tmp_path / "epoch-target.json"
    target.write_text(json.dumps(_valid_contract()), encoding="utf-8")
    contract = tmp_path / reproducible.EPOCH_PATH
    contract.parent.mkdir(parents=True)
    try:
        contract.symlink_to(target)
    except OSError:
        pytest.skip("host cannot create symlinks")
    with pytest.raises(reproducible.ReproducibleWheelError, match="regular file"):
        reproducible.load_source_date_epoch(tmp_path)


def test_build_wheel_sets_deterministic_environment_and_returns_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    output = tmp_path / "dist"
    source.mkdir()
    _write_contract(source, _valid_contract())
    captured: dict[str, object] = {}

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured["command"] = command
        captured["kwargs"] = kwargs
        wheel_dir = Path(command[command.index("--wheel-dir") + 1])
        wheel_dir.mkdir(parents=True, exist_ok=True)
        (wheel_dir / "fixture-1-py3-none-any.whl").write_bytes(b"wheel-bytes")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(reproducible.subprocess, "run", fake_run)
    result = reproducible.build_wheel(source, output)
    environment = captured["kwargs"]["env"]  # type: ignore[index]
    assert environment["SOURCE_DATE_EPOCH"] == "946684800"  # type: ignore[index]
    assert environment["PYTHONHASHSEED"] == "0"  # type: ignore[index]
    assert environment["PYTHONDONTWRITEBYTECODE"] == "1"  # type: ignore[index]
    assert result["wheel"] == {
        "name": "fixture-1-py3-none-any.whl",
        "bytes": 11,
        "sha256": "9ceb18f15662bb87e54af2f5953c0484d2ef76f5444d87913360b9ef87d7296d",
    }


@pytest.mark.skipif(reproducible.fcntl is None, reason="advisory file locks are POSIX-only")
def test_build_wheel_holds_the_source_tree_build_lock_while_pip_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    output = tmp_path / "dist"
    source.mkdir()
    _write_contract(source, _valid_contract())
    held: list[bool] = []

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        descriptor = os.open(source / reproducible.BUILD_LOCK_PATH, os.O_RDWR)
        try:
            reproducible.fcntl.flock(descriptor, reproducible.fcntl.LOCK_EX | reproducible.fcntl.LOCK_NB)
        except BlockingIOError:
            held.append(True)
        else:
            held.append(False)
        finally:
            os.close(descriptor)
        wheel_dir = Path(command[command.index("--wheel-dir") + 1])
        (wheel_dir / "fixture-1-py3-none-any.whl").write_bytes(b"wheel-bytes")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(reproducible.subprocess, "run", fake_run)
    reproducible.build_wheel(source, output)
    assert held == [True]


def test_build_wheel_clears_stale_setuptools_staging_before_pip_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    output = tmp_path / "dist"
    source.mkdir()
    _write_contract(source, _valid_contract())
    removed = source / "build" / "lib" / "removed_package" / "__init__.py"
    removed.parent.mkdir(parents=True)
    removed.write_text("", encoding="utf-8")
    (source / "build" / "bdist.linux-x86_64" / "wheel").mkdir(parents=True)
    seen: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append(sorted(path.name for path in (source / "build").iterdir()))
        wheel_dir = Path(command[command.index("--wheel-dir") + 1])
        (wheel_dir / "fixture-1-py3-none-any.whl").write_bytes(b"wheel-bytes")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(reproducible.subprocess, "run", fake_run)
    reproducible.build_wheel(source, output)
    assert seen == [[reproducible.BUILD_LOCK_PATH.name] if reproducible.fcntl is not None else []]


@pytest.mark.skipif(os.name == "nt", reason="creating symlinks needs privileges on Windows")
def test_build_wheel_refuses_a_symlinked_build_directory(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    _write_contract(source, _valid_contract())
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "lib").mkdir(parents=True)
    (source / "build").symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(reproducible.ReproducibleWheelError, match="must not be a symlink"):
        reproducible.build_wheel(source, tmp_path / "dist")
    assert (elsewhere / "lib").is_dir()


def test_build_wheel_rejects_nonempty_output(tmp_path: Path) -> None:
    source = tmp_path / "source"
    output = tmp_path / "dist"
    source.mkdir()
    output.mkdir()
    (output / "existing").write_text("occupied", encoding="utf-8")
    _write_contract(source, _valid_contract())
    with pytest.raises(reproducible.ReproducibleWheelError, match="must be empty"):
        reproducible.build_wheel(source, output)
