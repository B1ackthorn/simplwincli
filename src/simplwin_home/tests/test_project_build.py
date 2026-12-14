from __future__ import annotations

import os
import sys

import pytest

from simplwin_home import project_build


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_build_paths_accept_aliased_ancestors_and_refuse_linked_children(tmp_path):
    real = tmp_path / "real"
    root = real / "builds"
    root.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    linked = root / "linked"
    linked.symlink_to(root, target_is_directory=True)

    assert project_build._work_root(alias / "builds") == root.resolve()
    assert project_build._new_output_path(alias / "builds" / "out") == root.resolve() / "out"
    with pytest.raises(project_build.LockedHomeBuildError, match="work_root"):
        project_build._work_root(alias / "builds" / "linked")
    with pytest.raises(project_build.LockedHomeBuildError, match="output must be"):
        project_build._new_output_path(alias / "builds" / "linked" / "out")
    with pytest.raises(project_build.LockedHomeBuildError, match="output must be"):
        project_build._new_output_path(alias / "builds" / "linked")


@pytest.mark.skipif(
    sys.platform not in {"linux", "darwin", "win32"},
    reason="requires an exclusive directory rename",
)
def test_publish_preserves_an_existing_directory_even_if_empty(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "report.json").write_bytes(b"{}\n")
    destination = tmp_path / "output"
    destination.mkdir()

    with pytest.raises(project_build.LockedHomeBuildError, match="appeared before"):
        project_build._publish_exclusive(staging, destination)
    assert list(destination.iterdir()) == []
    assert (staging / "report.json").read_bytes() == b"{}\n"

    destination.rmdir()
    project_build._publish_exclusive(staging, destination)
    assert (destination / "report.json").read_bytes() == b"{}\n"
    assert not staging.exists()


def test_the_workspace_holds_every_file_msbuild_would_otherwise_seek_in_its_parents(tmp_path):
    shared = tmp_path / "shared-temp"
    workspace = shared / "simplwin-home-project-x"
    workspace.mkdir(parents=True)
    for name in ("Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "Directory.Build.rsp"):
        (shared / name).write_text("planted")

    project_build._stop_upward_search(workspace)

    for name in ("Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props"):
        assert (workspace / name).read_bytes() == b"<Project />\n"
    assert (workspace / "Directory.Build.rsp").read_bytes() == b""
    assert (workspace / ".editorconfig").read_bytes() == b"root = true\n"
    with pytest.raises(FileExistsError):
        project_build._stop_upward_search(workspace)
