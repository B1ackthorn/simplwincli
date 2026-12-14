import json
import os
from pathlib import Path
import shlex
import sqlite3
import stat
import subprocess
import tempfile
import zipfile

import pytest

from simplwin_assets import AssetStore
from simplwin_catalog import cli, library_git
from simplwin_catalog.library import LibraryError, search_library
from simplwin_catalog.library_sources import edit_sources, import_user_source, read_sources, sync_source

URL = "https://code.example.org/owner/modules.git"
HOST = "code.example.org"


@pytest.fixture
def repository(tmp_path):
    bare, tree = tmp_path / "modules.git", tmp_path / "checkout"
    env = library_git._git_environment(tmp_path, "file")
    run = subprocess.run

    def git(*args):
        return run(["git", "-c", "user.email=fixture@example.org", "-c", "user.name=Fixture",
                    "-c", f"core.hooksPath={tmp_path / 'empty-hooks'}", *args], cwd=tmp_path, env=env, check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()

    git("init", "--bare", "--template=", str(bare))
    git("init", "--template=", "-b", "main", str(tree))
    modules = tree / "modules"
    modules.mkdir()
    (modules / "example.usp").write_text("DIGITAL_INPUT Test;\n")
    (modules / "large.usp").write_text("version https://git-lfs.github.com/spec/v1\noid sha256:" + "0"*64 + "\nsize 8\n")
    (tree / ".gitattributes").write_text("*.usp filter=lfs\n")
    (tree / ".gitmodules").write_text('[submodule "unused"]\npath = modules/sub\nurl = https://unused.example.org/sub\n')

    def advance():
        git("-C", str(tree), "add", ".")
        git("-C", str(tree), "commit", "--allow-empty", "-m", "fixture")
        git("-C", str(tree), "push", str(bare), "main")
        return git("-C", str(tree), "rev-parse", "HEAD")

    first = advance()
    git("-C", str(tree), "update-index", "--add", "--cacheinfo", "160000", first, "modules/sub")
    git("-C", str(tree), "commit", "-m", "gitlink")
    git("-C", str(tree), "push", str(bare), "main")
    return bare, tree, git("-C", str(tree), "rev-parse", "HEAD"), advance


def _local_transport(monkeypatch, bare, secret=None, ssh=False):
    original = subprocess.run
    calls = []
    private_paths = []

    def run(argv, **kw):
        args = list(argv)
        env = dict(kw["env"])
        calls.append((list(args), env.copy()))
        assert "GIT_CONFIG_NOSYSTEM" in env and env["GIT_CONFIG_GLOBAL"] == os.devnull
        if secret:
            assert secret not in json.dumps([args, env])
            if ssh:
                command = shlex.split(env["GIT_SSH_COMMAND"])
                key = Path(command[command.index("-i") + 1])
                assert key.read_text().rstrip() == secret
                if os.name != "nt":
                    assert stat.S_IMODE(key.stat().st_mode) == 0o600
                assert "-oStrictHostKeyChecking=yes" in command
                private_paths.append(key)
            else:
                helper = Path(env["GIT_ASKPASS"])
                value = original(["git", "-c", "credential.helper=", "credential", "fill"], env=env,
                                 input=b"protocol=https\nhost=code.example.org\n\n", check=True, capture_output=True)
                assert f"password={secret}" in value.stdout.decode().splitlines()
                private_paths.append(helper)
        if "fetch" in args or "ls-remote" in args:
            url = next(arg for arg in args if arg.startswith(("https://", "ssh://")))
            args[args.index(url)] = bare.as_uri()
            args[1:1] = ["-c", "protocol.file.allow=always"]
            env["GIT_ALLOW_PROTOCOL"] = "file"
        return original(args, **{**kw, "env": env})

    monkeypatch.setattr(library_git.subprocess, "run", run)
    return calls, private_paths


@pytest.mark.parametrize("ssh", [False, True])
def test_pinned_git_credentials_and_unchanged_sync(repository, tmp_path, monkeypatch, capsys, caplog, ssh):
    bare, tree, pin, advance = repository
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    sentinel = "synthetic-secret-for-library-import" + ("\nsecond-key-line" if ssh else "")
    from simplwin_fsio import create_exclusive

    create_exclusive(secrets / "module-reader", sentinel.encode())
    monkeypatch.setenv("SIMPLWIN_SECRET_ROOT", str(secrets))
    monkeypatch.setenv("UNRELATED_LIBRARY_SENTINEL", sentinel)
    monkeypatch.setenv("GIT_TRACE", sentinel)
    hooks = tmp_path / "template" / "hooks"
    hooks.mkdir(parents=True)
    marker = tmp_path / "hook-ran"
    hook = hooks / "post-checkout"
    hook.write_text("#!/bin/sh\ntouch " + shlex.quote(str(marker)) + "\n")
    hook.chmod(0o700)
    monkeypatch.setenv("GIT_TEMPLATE_DIR", str(hooks.parent))
    calls, private_paths = _local_transport(monkeypatch, bare, sentinel, ssh)
    root = tmp_path / "assets"
    path = root / "library-sources.json"
    url = URL.replace("https://", "ssh://") if ssh else URL
    common = ["library-source", "--store", str(root)]
    assert cli.main([*common, "add", "team", "--kind", "git", "--library-id", "team", "--location", url,
                     "--credential", "module-reader", "--subdir", "modules", "--allow-host", HOST, "--ref", "main"]) == 0
    config = read_sources(path)
    assert config["sources"]["team"]["commit"] == pin
    assert "ref" not in config["sources"]["team"]
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    capsys.readouterr()
    assert cli.main([*common, "sync", "team", "--plan"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["action"] == "planned" and not (root / "registry.sqlite3").exists()
    assert cli.main([*common, "sync", "team"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["version"] == "g" + pin[:12]
    assert result["catalog"] == plan["catalog"]
    assert result["source_kind"] == "git" and result["source_name"] == "team"
    assert result["counts"] == {"module": 1} and result["skipped"]["listed"][0]["reason"] == "Git LFS pointer"
    store = AssetStore(root, read_only=True)
    assert search_library(store)["results"][0]["name"] == "example.usp"
    old = store.db_path.read_bytes(), path.read_bytes()
    (tree / "notes.txt").write_text("different commit, same indexed module")
    new = advance()
    assert new != pin
    assert sync_source(store, config, "team")["action"] == "unchanged"
    assert old == (store.db_path.read_bytes(), path.read_bytes())
    edit_sources(path, "update", "team", fields={"commit": new})
    assert sync_source(store, read_sources(path), "team")["version"] == result["version"]
    (tree / "modules" / "example.usp").write_text("DIGITAL_INPUT Next;")
    advanced = advance()
    assert cli.main([*common, "sync", "team"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == result["version"]
    assert cli.main([*common, "update", "team", "--commit", advanced]) == 0
    capsys.readouterr()
    assert cli.main([*common, "sync", "team"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "g" + advanced[:12]
    assert not marker.exists()
    with sqlite3.connect(store.db_path) as conn:
        audit = repr(conn.execute("SELECT * FROM audit").fetchall())
    all_bytes = [p.read_bytes() for p in store.blob_root.rglob("*") if p.is_file()]
    inspected = [path.read_bytes(), store.db_path.read_bytes(), *all_bytes,
                 repr((calls, plan, result, audit, caplog.text, capsys.readouterr())).encode()]
    assert all(b"synthetic-secret-for-library-import" not in value for value in inspected)
    assert all(not path.exists() for path in private_paths)
    assert all((d.license_class, d.distribution) == ("organization-licensed", "server-only") for d in store.list_assets())


def test_git_cli_and_refusals(repository, tmp_path, monkeypatch, capsys):
    bare, _, pin, _ = repository
    calls, _ = _local_transport(monkeypatch, bare)
    root = tmp_path / "s"
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"schema_version": "simplwin.library-sources/v1", "sources": {}, "allowed_hosts": [HOST]}))
    base = ["library-import", "--store", str(root), "--sources", str(path), "--library-id", "direct", "--origin", "user"]
    for url, rev in [(URL.replace(HOST, "outside.example.org"), pin), (URL.replace("code.", "user@code."), pin),
                     (URL, "main"), (bare.as_uri(), pin)]:
        assert cli.main([*base, "--git", url, "--commit", rev, "--plan"]) == 2
        assert calls == []
    assert cli.main([*base, "--git", URL, "--commit", "0"*40, "--plan"]) == 2
    assert cli.main([*base, "--git", URL, "--commit", pin, "--subdir", "../", "--plan"]) == 2
    assert cli.main([*base, "--git", URL, "--commit", pin, "--subdir", "modules"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["git_commit"] == pin and receipt["action"] == "imported"


def test_git_import_through_a_symlinked_temporary_directory(repository, tmp_path, monkeypatch, capsys):
    bare, _, pin, _ = repository
    _local_transport(monkeypatch, bare)
    real, link = tmp_path / "real-tmp", tmp_path / "link-tmp"
    real.mkdir()
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("this host cannot create directory symlinks")
    monkeypatch.setattr(tempfile, "tempdir", str(link))
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"schema_version": "simplwin.library-sources/v1", "sources": {}, "allowed_hosts": [HOST]}))
    assert cli.main(["library-import", "--store", str(tmp_path / "s"), "--sources", str(path), "--library-id",
                     "direct", "--origin", "user", "--git", URL, "--commit", pin, "--subdir", "modules"]) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "imported"


def test_git_refusal_discards_child_diagnostics(tmp_path, monkeypatch, caplog):
    sentinel = "child-error-sentinel"
    def denied(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, b"", sentinel.encode())
    monkeypatch.setattr(library_git.subprocess, "run", denied)
    with pytest.raises(LibraryError) as exc:
        library_git.import_library_git(None, URL, commit="1"*40, hosts=[HOST], plan=True)
    assert sentinel not in str(exc.value) + caplog.text


def test_named_sources_round_trip_and_sync_all(tmp_path, monkeypatch, capsys):
    root = tmp_path / "assets"
    folder = tmp_path / "modules"
    folder.mkdir()
    (folder / "demo.usp").write_text("DIGITAL_INPUT Pin;")
    path = tmp_path / "catalog.json"
    monkeypatch.setenv("SIMPLWIN_LIBRARY_SOURCES", str(path))
    base = ["library-source", "--store", str(root)]
    def call(args, code=0):
        assert cli.main([*base, *args]) == code
        return json.loads(capsys.readouterr().out)
    for name, location in [("broken", tmp_path / "missing"), ("working", folder)]:
        call(["add", name, "--kind", "folder", "--location", str(location), "--library-id", name])
    assert set(call(["list"])["sources"]) == {"broken", "working"}
    assert call(["show", "working"])["origin"] == "user"
    synced = call(["sync", "--all"], 2)
    assert synced["sources"]["broken"]["action"] == "refused"
    assert synced["sources"]["working"]["action"] == "imported"
    def stamps():
        return {p: p.stat().st_mtime_ns for p in [root, path, *root.rglob("*")]}
    before = stamps()
    assert call(["sync", "working"])["action"] == "unchanged"
    assert stamps() == before
    (folder / "demo.usp").write_text("DIGITAL_INPUT Other;")
    assert call(["sync", "working"])["version"] != synced["sources"]["working"]["version"]
    assert len(search_library(AssetStore(root))["results"]) == 2
    call(["remove", "broken"])
    assert set(call(["list"])["sources"]) == {"working"}
    assert set(call(["list", "--sources", str(tmp_path / "empty")])["sources"]) == set()


def test_archive_source_reuses_a_direct_import(tmp_path, capsys):
    root = tmp_path / "store"
    archive = tmp_path / "modules.zip"
    with zipfile.ZipFile(archive, "w") as f:
        f.writestr("one.usp", "DIGITAL_INPUT One;")
    assert cli.main(["library-import", "--store", str(root), "--archive", str(archive),
                     "--library-id", "pkg", "--origin", "user"]) == 0
    direct = json.loads(capsys.readouterr().out)
    common = ["library-source", "--store", str(root)]
    assert cli.main([*common, "add", "pack", "--kind", "archive", "--library-id", "pkg", "--location", str(archive)]) == 0
    capsys.readouterr()
    assert cli.main([*common, "sync", "pack"]) == 0
    synced = json.loads(capsys.readouterr().out)
    assert synced["action"] == "unchanged" and synced["catalog"] == direct["catalog"]


def test_partial_library_publication_rolls_back(tmp_path, monkeypatch):
    from simplwin_catalog.library_ingest import import_library

    root = tmp_path / "modules"
    root.mkdir()
    (root / "one.usp").write_text("DIGITAL_INPUT One;")
    store = AssetStore(tmp_path / "store", create=True)
    def interrupted(*args):
        raise OSError("snapshot publication interrupted")
    with monkeypatch.context() as patch:
        patch.setattr(AssetStore, "create_snapshot", interrupted)
        with pytest.raises(OSError, match="interrupted"):
            import_library(store, root, library_id="modules", origin="user")
    assert not store.list_assets() and not store.list_snapshots()
    assert import_library(store, root, library_id="modules", origin="user")["action"] == "imported"


def test_local_import_accepts_aliases_above_the_root_and_refuses_links_below(tmp_path, monkeypatch):
    real = tmp_path / "real"
    folder = real / "libraries" / "example"
    folder.mkdir(parents=True)
    (folder / "sample.usp").write_bytes(b"DIGITAL_INPUT Example;")
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    root = alias / "libraries"
    monkeypatch.setenv("SIMPLWIN_LIBRARY_IMPORT_ROOT", str(root))
    store = AssetStore(tmp_path / "store", create=True)
    for path in ("example", str(root / "example"), str(folder.resolve())):
        assert import_user_source(store.root, path, library_id="example")["counts"] == {"module": 1}
    (root / "link").symlink_to(folder, target_is_directory=True)
    for path in ("link", str(root / "link"), "../libraries/example"):
        with pytest.raises(LibraryError, match="import root"):
            import_user_source(store.root, path, library_id="example")

def test_windows_git_uses_the_installed_git_and_system_directories(tmp_path, monkeypatch):
    from types import SimpleNamespace

    system = tmp_path / "Windows"
    git = tmp_path / "Git" / "cmd" / "git.exe"
    monkeypatch.setattr(library_git, "os", SimpleNamespace(name="nt", defpath="", devnull="nul", pathsep=";",
                                                          environ={"SystemRoot": str(system)}))
    monkeypatch.setattr(library_git.shutil, "which", lambda name: str(git))
    env = library_git._git_environment(tmp_path, "https")
    assert env["SystemRoot"] == str(system)
    assert env["PATH"].split(";") == [str(git.parent), str(system / "System32")]
