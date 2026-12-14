from __future__ import annotations

from pathlib import Path

import pytest

import ctpdbg
from smw_parser.sig_parser import _synthetic_sig


@pytest.fixture(autouse=True)
def _empty_name_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ctpdbg, "_NAME_TO_HANDLE", {})
    monkeypatch.setattr(ctpdbg, "_HANDLE_TO_NAME", {})


@pytest.fixture
def no_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a, **_k):
        raise AssertionError("a processor was contacted")

    monkeypatch.setattr(ctpdbg, "CtpClient", refuse)


def _sig(tmp_path: Path) -> Path:
    path = tmp_path / "running.sig"
    path.write_bytes(_synthetic_sig())
    return path


def test_a_name_resolves_through_the_running_builds_sig(tmp_path: Path) -> None:
    assert ctpdbg.load_signal_map(str(_sig(tmp_path))) > 0
    name, signum = next(iter(ctpdbg._NAME_TO_HANDLE.items()))
    assert ctpdbg.resolve_signal(name) == signum
    assert ctpdbg._HANDLE_TO_NAME[signum] == name


def test_a_smw_is_refused_as_a_name_table(tmp_path: Path) -> None:
    program = tmp_path / "program.smw"
    program.write_bytes(b"")
    with pytest.raises(ValueError, match=r"\.sig"):
        ctpdbg.load_signal_map(str(program))


def test_numbers_resolve_without_a_table() -> None:
    assert ctpdbg.resolve_signal("0x000B") == 11
    assert ctpdbg.resolve_signal("12") == 12
    assert ctpdbg.resolve_signal("Some_Name") is None


@pytest.mark.parametrize("argv", [
    ["192.0.2.1", "set", "Some_Name", "1"],
    ["192.0.2.1", "watch", "0x000B", "Some_Name"],
])
def test_a_name_without_a_table_is_refused_before_connecting(
    argv: list[str], no_connection: None, capsys: pytest.CaptureFixture[str]
) -> None:
    assert ctpdbg.main(argv) == 2
    assert "--signals-from" in capsys.readouterr().err


def test_a_smw_given_as_the_table_is_refused_before_connecting(
    tmp_path: Path, no_connection: None, capsys: pytest.CaptureFixture[str]
) -> None:
    program = tmp_path / "program.smw"
    program.write_bytes(b"")
    assert ctpdbg.main(["192.0.2.1", "watch", "--signals-from", str(program), "Some_Name"]) == 1
    assert ".sig" in capsys.readouterr().err


def test_a_scenario_needs_the_running_builds_sig(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    args = ctpdbg.build_parser().parse_args(["192.0.2.1", "scenario", "s.json", "--source", "p.smw"])
    assert ctpdbg.cmd_scenario(None, args) == 2
    assert "--signals-from" in capsys.readouterr().err
