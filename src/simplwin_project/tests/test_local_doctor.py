import subprocess
import sys
from types import SimpleNamespace

import pytest

from simplwin_clz.open_compiler import CSC_ENV, DOTNET_ENV, NET472_REFS_ENV
from simplwin_project import local_doctor
from simplwin_project.local_doctor import prerequisites


def test_unsupported_python_has_an_install_remedy(monkeypatch):
    monkeypatch.setattr(sys, "version_info", (3, 11))
    with pytest.raises(ValueError, match="install Python 3.12 or 3.13"):
        prerequisites()


@pytest.mark.parametrize(("missing", "remedy"), [
    (DOTNET_ENV, "install the .NET SDK"),
    (CSC_ENV, "install the .NET SDK"),
    (NET472_REFS_ENV, "Microsoft.NETFramework.ReferenceAssemblies.net472"),
])
def test_missing_compiler_component_has_an_install_remedy(tmp_path, monkeypatch, missing, remedy):
    for key in (DOTNET_ENV, CSC_ENV, NET472_REFS_ENV):
        path = tmp_path / key
        if key != missing:
            path.touch()
        monkeypatch.setenv(key, str(path))
    with pytest.raises(ValueError, match=remedy):
        prerequisites()


def test_a_slow_compiler_start_is_not_reported_as_a_broken_sdk(tmp_path, monkeypatch):
    toolchain = SimpleNamespace(dotnet_exe=tmp_path / "dotnet", csc_dll=tmp_path / "csc.dll", reference_dir=tmp_path)
    monkeypatch.setattr(local_doctor, "discover_open_toolchain", lambda: toolchain)

    def slow(command, **options):
        raise subprocess.TimeoutExpired(command, options["timeout"])

    monkeypatch.setattr(local_doctor.subprocess, "run", slow)
    with pytest.raises(ValueError, match="gave no answer in 60 s; run the command again"):
        prerequisites()
