from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from simplwin_home import cli


@pytest.mark.parametrize("provider", [[], ["--provider", "vendor-local"]])
def test_build_requires_explicit_provider_before_backend(monkeypatch, tmp_path: Path, capsys, provider) -> None:
    called = False

    def build(*args, **kwargs):
        nonlocal called
        called = True

    monkeypatch.setattr(cli, "build_locked_home_project", build)
    with pytest.raises(SystemExit) as exc:
        cli.main([
            "build", *provider, "--manifest", "project.json", "--lock", "project.lock.json",
            "--store", "assets", "--output", str(tmp_path / "out"),
        ])
    assert exc.value.code == 2
    assert called is False
    if provider:
        assert "(choose from ide)" in capsys.readouterr().err.replace("'", "")


def test_build_passes_explicit_local_provider_to_backend(monkeypatch, tmp_path: Path, capsys) -> None:
    output = tmp_path / "out"
    expected = {"schema_version": "simplwin.home-project-result/v1", "provider": "ide"}

    def build(manifest, lock, store, destination, **kwargs):
        assert (manifest, lock, store, destination) == (
            Path("project.json"), Path("project.lock.json"), Path("assets"), output,
        )
        assert kwargs["dotnet_exe"] == Path("/opt/dotnet/dotnet")
        assert kwargs["timeout_seconds"] == 120
        return SimpleNamespace(report=expected)

    monkeypatch.setattr(cli, "build_locked_home_project", build)
    assert cli.main([
        "build", "--provider", "ide", "--manifest", "project.json",
        "--lock", "project.lock.json", "--store", "assets", "--output", str(output),
        "--dotnet", "/opt/dotnet/dotnet", "--timeout-seconds", "120",
    ]) == 0
    assert json.loads(capsys.readouterr().out) == expected


def test_toolchain_profile_exposes_pinned_identity(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "discover_home_toolchain", lambda path: {"version": "8.0.423"})
    assert cli.main(["toolchain-profile", "--dotnet", "/opt/dotnet/dotnet"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "schema_version": "simplwin.home-toolchain-profile/v1",
        "toolchain": {"version": "8.0.423"},
    }


def test_validate_corpus_refuses_a_bad_contract_without_a_traceback(tmp_path: Path, capsys) -> None:
    contract = tmp_path / "corpus.json"
    contract.write_text("{}")
    assert cli.main(["validate-corpus", str(contract), "--checkout", str(tmp_path)]) == 2
    assert "home validate-corpus refused: home corpus keys disagree" in capsys.readouterr().err
