from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_authoring import ModuleUpgradeOutcome
from simplwin_authoring import cli


def _arguments(command: str, tmp_path: Path) -> list[str]:
    arguments = [
        command,
        "--before-manifest",
        str(tmp_path / "before.project.json"),
        "--before-lock",
        str(tmp_path / "before.lock.json"),
        "--after-manifest",
        str(tmp_path / "after.project.json"),
        "--after-lock",
        str(tmp_path / "after.lock.json"),
        "--store",
        str(tmp_path / "assets"),
        "--request",
        str(tmp_path / "request.json"),
        "--project-root",
        str(tmp_path),
    ]
    if command == "upgrade-bundle":
        arguments.extend(("--output", str(tmp_path / "candidate")))
    return arguments


def test_upgrade_plan_returns_typed_refusal_exit_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    report = {
        "schema_version": "simplwin.module-upgrade-result/v1",
        "success": False,
        "result_kind": "classification-not-eligible",
    }
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def plan(*args, **kwargs):
        calls.append((args, kwargs))
        return ModuleUpgradeOutcome(False, b"source", report)

    monkeypatch.setattr(cli, "plan_module_upgrade", plan)
    assert cli.main(_arguments("upgrade-plan", tmp_path)) == 1
    assert '"result_kind": "classification-not-eligible"' in capsys.readouterr().out
    assert calls[0][0][-1] == tmp_path / "request.json"
    assert calls[0][1] == {"project_root": tmp_path}


def test_upgrade_bundle_requires_explicit_authorization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        cli,
        "bundle_module_upgrade",
        lambda *args, **kwargs: pytest.fail("unauthorized bundle was invoked"),
    )
    assert cli.main(_arguments("upgrade-bundle", tmp_path)) == 2
    assert "upgrade-bundle requires --authorize-write" in capsys.readouterr().err


def test_upgrade_bundle_routes_new_output_and_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = {
        "schema_version": "simplwin.module-upgrade-result/v1",
        "success": True,
        "result_kind": "candidate-ready",
    }
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []
    writes: list[tuple[Path, object]] = []

    def bundle(*args, **kwargs):
        calls.append((args, kwargs))
        return ModuleUpgradeOutcome(True, b"source", report)

    monkeypatch.setattr(cli, "bundle_module_upgrade", bundle)
    monkeypatch.setattr(cli, "write_result", lambda path, value: writes.append((path, value)))
    result_path = tmp_path / "result.json"
    arguments = _arguments("upgrade-bundle", tmp_path) + [
        "--authorize-write",
        "--result",
        str(result_path),
    ]
    assert cli.main(arguments) == 0
    assert calls[0][0][-1] == tmp_path / "candidate"
    assert calls[0][1] == {"project_root": tmp_path}
    assert writes == [(result_path, report)]
