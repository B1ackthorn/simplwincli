import pytest


@pytest.fixture
def per_symbol_fixture_builds(monkeypatch):
    from functools import partial
    from simpl_compiler import product_cli, project_build

    compile_fixture = partial(project_build.compile_locked_project, allow_per_symbol=True)
    monkeypatch.setattr(project_build, "compile_locked_project", compile_fixture)
    monkeypatch.setattr(product_cli, "compile_locked_project", compile_fixture)
    return compile_fixture


@pytest.fixture
def fixed_build_clock(monkeypatch):
    from datetime import datetime
    from simpl_compiler import project_build

    class FixedClock(datetime):
        """A build stamps its compile time to the minute; one instant keeps two builds of one project equal."""

        @classmethod
        def now(cls, tz=None):
            moment = datetime(2026, 1, 2, 3, 4, 59, 999000)
            return moment.astimezone(tz) if tz else moment

    monkeypatch.setattr(project_build, "datetime", FixedClock)


@pytest.fixture(autouse=True)
def _isolated_auth_ledger(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("SIMPLWIN_AUTH_LEDGER_DIR", str(tmp_path_factory.mktemp("auth-ledger")))
    monkeypatch.delenv("SIMPLWIN_TARGET_ROUTES", raising=False)
    monkeypatch.delenv("SIMPLWIN_SITE_PROFILE", raising=False)


@pytest.fixture
def socket_dir():
    """A short folder for Unix sockets: macOS limits their path to 104 bytes, and its temp folder is long."""
    import os
    import shutil
    import socket
    import tempfile
    from pathlib import Path

    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("needs Unix domain sockets")
    folder = tempfile.mkdtemp(prefix="sw-", dir="/tmp" if os.path.isdir("/tmp") else None)
    yield Path(folder)
    shutil.rmtree(folder, ignore_errors=True)


_SMW_ANALYSIS_CACHE: dict = {}


def _file_key(path, *rest):
    import os

    stat = os.stat(path)
    return (str(path), stat.st_mtime_ns, stat.st_size, *rest)


@pytest.fixture
def memoized_smw_analysis():
    from smw_parser.parse_smw import Program, RawDocument
    from smw_parser.semantic_ir import SemanticProgramIR

    original_parse = RawDocument.parse.__func__
    original_load = Program.load.__func__
    original_ir = SemanticProgramIR.from_program.__func__
    original_from_raw = Program.from_raw.__func__

    def parse(cls, path, tolerant=False):
        try:
            key = ("raw", _file_key(path, tolerant))
        except OSError:
            return original_parse(cls, path, tolerant)
        if key not in _SMW_ANALYSIS_CACHE:
            _SMW_ANALYSIS_CACHE[key] = original_parse(cls, path, tolerant)
        return _SMW_ANALYSIS_CACHE[key]

    def load(cls, path, tolerant=False):
        try:
            key = ("program", _file_key(path, tolerant))
        except OSError:
            return original_load(cls, path, tolerant)
        if key not in _SMW_ANALYSIS_CACHE:
            _SMW_ANALYSIS_CACHE[key] = original_load(cls, path, tolerant)
        return _SMW_ANALYSIS_CACHE[key]

    def derived(kind, original, cls, source, *args):
        key = (kind, id(source), args)
        hit = _SMW_ANALYSIS_CACHE.get(key)
        if hit is None or hit[0] is not source:
            hit = (source, original(cls, source, *args))
            _SMW_ANALYSIS_CACHE[key] = hit
        return hit[1]

    def from_raw(cls, raw, path=""):
        return derived("from_raw", original_from_raw, cls, raw, path)

    def from_program(cls, program):
        return derived("ir", original_ir, cls, program)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(RawDocument, "parse", classmethod(parse))
        patch.setattr(Program, "load", classmethod(load))
        patch.setattr(Program, "from_raw", classmethod(from_raw))
        patch.setattr(SemanticProgramIR, "from_program", classmethod(from_program))
        yield


_MANIFEST_CACHE: dict = {}


@pytest.fixture
def memoized_implementation_manifest(monkeypatch):
    from pathlib import Path

    from simpl_compiler import build_graph

    original = build_graph._implementation_manifest
    installed = Path(build_graph.__file__).resolve().parent.parent

    def manifest(package_root):
        if Path(package_root).absolute() != installed:
            return original(package_root)
        if "installed" not in _MANIFEST_CACHE:
            _MANIFEST_CACHE["installed"] = original(package_root)
        return _MANIFEST_CACHE["installed"]

    monkeypatch.setattr(build_graph, "_implementation_manifest", manifest)


@pytest.fixture
def relaxed_store_durability(monkeypatch):
    import os
    import sqlite3

    connect = sqlite3.connect

    def relaxed_connect(*args, **kwargs):
        connection = connect(*args, **kwargs)
        connection.execute("PRAGMA synchronous=OFF")
        return connection

    monkeypatch.setattr(sqlite3, "connect", relaxed_connect)
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


@pytest.fixture
def installed_device_cues(tmp_path, monkeypatch):
    from simplwin_assets import AssetStore
    from smw_parser.tests.device_tree_fixture import install_fixture_cues

    store = AssetStore(tmp_path / "cue-store", create=True)
    snapshot = install_fixture_cues(store)
    monkeypatch.setenv("SIMPLWIN_ASSET_STORE", str(store.root))
    monkeypatch.setenv("SIMPLWIN_DEVICE_CUES_VERSION", snapshot.version)
    return store
