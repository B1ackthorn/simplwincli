import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import random
import sqlite3
import tarfile
import zipfile

import pytest

from simplwin_assets import AssetStore
from simplwin_catalog import cli, library_archive
from simplwin_catalog.library import LibraryError
from simplwin_catalog.library_archive import extract_library_archive
from simplwin_catalog.library_ingest import import_library, import_library_archive
from simplwin_catalog.library_sources import import_user_source

MODULE = b"[\r\nObjTp=Sm\r\nH=800\r\nSmC=103\r\nNm=Synthetic.csp\r\n]\r\n"


def _modules(path: Path, names=("Alpha.umc", "Beta.umc")) -> Path:
    path.mkdir()
    for name in names:
        (path / name).write_bytes(MODULE)
    (path / "notes.txt").write_text("not a module")
    (path / "bin").mkdir()
    (path / "bin" / "Junk.umc").write_bytes(b"x")
    return path


def _zip(tree: Path, target: Path) -> Path:
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in sorted(tree.rglob("*")):
            if item.is_file():
                archive.write(item, item.relative_to(tree).as_posix())
    return target


def _registry(store: AssetStore):
    connection = sqlite3.connect(store.db_path)
    try:
        return [connection.execute(f"SELECT * FROM {t} ORDER BY 1,2").fetchall()
                for t in ("assets", "snapshots", "snapshot_assets")]
    finally:
        connection.close()


def _import(store, source, **kwargs):
    return import_library(store, source, library_id="mine", origin="user", **kwargs)


def test_archive_matches_folder_import(tmp_path):
    tree = _modules(tmp_path / "tree")
    archive = _zip(tree, tmp_path / "Library.zip")
    from_tree = _import(AssetStore(tmp_path / "a", create=True), tree)
    from_zip = import_library_archive(AssetStore(tmp_path / "b", create=True), archive, library_id="mine", origin="user")
    assert from_zip["version"] == from_tree["version"]
    assert from_zip["counts"] == from_tree["counts"] == {"module": 2}
    assert from_zip["archive_sha256"] and "archive_sha256" not in from_tree
    assert from_zip["source_uri"].startswith("library-archive:Library.zip@sha256:")
    assert from_tree["source_uri"] == "library-tree:tree"
    assert str(tmp_path) not in json.dumps(from_zip) + json.dumps(from_tree)


def test_derived_version_is_stable_and_follows_content(tmp_path):
    first = _modules(tmp_path / "one")
    second = _modules(tmp_path / "two")
    changed = _modules(tmp_path / "three")
    (changed / "Alpha.umc").write_bytes(MODULE + b"\r\n")
    versions = [_import(AssetStore(tmp_path / f"s{i}", create=True), t)["version"] for i, t in enumerate((first, second, changed))]
    assert versions[0] == versions[1] != versions[2]


def test_plan_writes_nothing_and_reports_skips(tmp_path):
    tree = _modules(tmp_path / "tree")
    store = AssetStore(tmp_path / "store", create=True)
    before = _registry(store)
    blobs = sorted(p for p in store.blob_root.rglob("*") if p.is_file())
    report = _import(store, tree, plan=True)
    assert report["plan"] and report["written"] is False
    assert report["counts"] == {"module": 2}
    skipped = {item["path"]: item["reason"] for item in report["skipped"]["listed"]}
    assert skipped["notes.txt"] == "unsupported file type"
    assert "excluded directory bin" in skipped["bin/Junk.umc"]
    assert _registry(store) == before
    assert sorted(p for p in store.blob_root.rglob("*") if p.is_file()) == blobs
    assert _import(store, tree)["skipped"]["count"] == 2


def test_skipped_report_is_capped(tmp_path):
    tree = _modules(tmp_path / "tree")
    for number in range(60):
        (tree / f"extra{number}.txt").write_text("x")
    skipped = _import(AssetStore(tmp_path / "store", create=True), tree, plan=True)["skipped"]
    assert skipped["count"] == 62 and len(skipped["listed"]) == 50 and skipped["truncated"]


def test_refused_reimport_leaves_no_new_rows(tmp_path):
    tree = _modules(tmp_path / "tree")
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tree, version="one")
    before = _registry(store)
    (tree / "Alpha.umc").write_bytes(MODULE + b"\r\n")
    (tree / "Gamma.umc").write_bytes(MODULE)
    with pytest.raises(LibraryError, match="immutable library input changed"):
        _import(store, tree, version="one")
    assert _registry(store) == before


def test_plan_reports_a_refusal_without_writing(tmp_path):
    tree = _modules(tmp_path / "tree")
    store = AssetStore(tmp_path / "store", create=True)
    _import(store, tree, version="one")
    before = _registry(store)
    (tree / "Beta.umc").write_bytes(MODULE + b"\r\n")
    with pytest.raises(LibraryError, match="immutable"):
        _import(store, tree, version="one", plan=True)
    assert _registry(store) == before


def _write_zip(path: Path, members, *, compression=zipfile.ZIP_STORED):
    with zipfile.ZipFile(path, "w", compression) as archive:
        for item, payload in members:
            archive.writestr(item, payload)
    return path


def _write_tar(path, members):
    with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for item, payload in members:
            if isinstance(item, str):
                item = tarfile.TarInfo(item)
            item.size = len(payload)
            archive.addfile(item, io.BytesIO(payload))
    return path


@pytest.mark.parametrize("suffix", [".tar.gz", ".tgz"])
def test_tar_matches_zip_store_and_import_routes(tmp_path, suffix, monkeypatch, capsys):
    tree = _modules(tmp_path / "tree")
    zipped = _zip(tree, tmp_path / "modules.zip")
    directory = tarfile.TarInfo("./")
    directory.type = tarfile.DIRTYPE
    members = [(p.relative_to(tree).as_posix(), p.read_bytes()) for p in tree.rglob("*") if p.is_file()]
    tar = _write_tar(tmp_path / ("modules" + suffix), [(directory, b""), *members])
    zip_store = AssetStore(tmp_path / "zip-store", create=True)
    twin = import_library_archive(zip_store, zipped, library_id="mine", origin="user")
    store = AssetStore(tmp_path / "tar-store", create=True)
    assert cli.main(["library-import", "--archive", str(tar), "--store", str(store.root),
                     "--library-id", "mine", "--origin", "user"]) == 0
    actual = json.loads(capsys.readouterr().out)
    for key in ("version", "counts", "skipped", "snapshot_id", "snapshot_version", "input_manifest_sha256"):
        assert actual[key] == twin[key]
    def modules(asset_store):
        return {(a.logical_path, a.sha256) for a in asset_store.list_assets() if a.logical_path.endswith(".umc")}

    assert len(modules(store)) == 2 and modules(store) == modules(zip_store)
    assert actual["archive_sha256"] == sha256(tar.read_bytes()).hexdigest() != twin["archive_sha256"]
    monkeypatch.setenv("SIMPLWIN_LIBRARY_IMPORT_ROOT", str(tmp_path))
    assert import_user_source(store.root, tar.name, library_id="mine")["catalog_sha256"] == actual["catalog"]["sha256"]
    assert cli.main(["library-source", "add", "saved", "--store", str(store.root), "--kind", "archive",
                     "--library-id", "mine", "--location", str(tar)]) == 0
    assert import_user_source(store.root, "saved", plan_only=False)["action"] == "unchanged"


def _extract(path, tmp_path, **limits):
    destination = tmp_path / "out"
    destination.mkdir(exist_ok=True)
    limits = {"max_members": 100, "max_expanded": 10**8, "max_member": 10**7, **limits}
    return extract_library_archive(path, destination, **limits)


@pytest.fixture
def refuse_before_write(tmp_path, monkeypatch):
    def unexpected_write(*args):
        pytest.fail("archive validation created a member")
    monkeypatch.setattr(library_archive, "_write_member", unexpected_write)
    def check(path, message, **limits):
        with pytest.raises(LibraryError, match=message):
            _extract(path, tmp_path, **limits)
        assert not list((tmp_path / "out").iterdir())
    return check


@pytest.mark.parametrize("name", ["/abs.umc", "../up.umc", "dir/../up.umc", "a\\b.umc", "C:drive.umc", "tab\t.umc",
                                  ".. /up.umc", "NUL.txt"])
def test_tar_unsafe_paths(tmp_path, name, refuse_before_write):
    refuse_before_write(_write_tar(tmp_path / "a.tgz", [("ok", b"1"), (name, b"2")]), "unsafe member")


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE,
    tarfile.FIFOTYPE, tarfile.GNUTYPE_SPARSE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK,
    tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, b"?", tarfile.CONTTYPE])
def test_tar_refuses_nonstandard_member_types(tmp_path, kind, refuse_before_write):
    item = tarfile.TarInfo("entry")
    item.type = kind
    item.linkname = "ok"
    refuse_before_write(_write_tar(tmp_path / "a.tgz", [("ok", b"1"), (item, b"")]), "unsupported tar member type")


@pytest.mark.parametrize("names", [
    ("A.umc", "a.UMC"), ("same", "same"), ("A/one", "a/two"), ("A", "a/file"), ("a/file", "A")
])
def test_tar_path_collisions(tmp_path, names, refuse_before_write):
    path = _write_tar(tmp_path / "a.tgz", [(name, b"x") for name in names])
    refuse_before_write(path, "case-colliding|file and a folder")


@pytest.mark.parametrize("directory_first", [False, True])
def test_tar_explicit_directory_conflict(tmp_path, directory_first, refuse_before_write):
    directory = tarfile.TarInfo("a")
    directory.type = tarfile.DIRTYPE
    entries = [(directory, b""), ("A", b"1")]
    refuse_before_write(_write_tar(tmp_path / "a.tgz", entries if directory_first else reversed(entries)),
                        "file and a folder")


def test_tar_rejects_directory_payload(tmp_path, refuse_before_write):
    directory = tarfile.TarInfo("dir")
    directory.type = tarfile.DIRTYPE
    refuse_before_write(_write_tar(tmp_path / "a.tgz", [("ok", b"1"), (directory, b"1")]), "invalid size")


@pytest.mark.parametrize(("limits", "error"), [
    ({"max_members": 2}, "member-count"), ({"max_member": 3}, "member exceeds"),
    ({"max_expanded": 6}, "expanded byte limit"),
])
def test_tar_caps(tmp_path, limits, error, refuse_before_write):
    directory = tarfile.TarInfo("dir")
    directory.type = tarfile.DIRTYPE
    path = _write_tar(tmp_path / "a.tgz", [(directory, b""), ("dir/a", b"123"), ("b", b"4567")])
    refuse_before_write(path, error, **limits)


def test_gzip_ratio_stops_at_cap(tmp_path, monkeypatch, refuse_before_write):
    path = _write_tar(tmp_path / "a.tgz", [("ok", b"1"), ("repeat", bytes(8192))])
    monkeypatch.setattr(library_archive, "RATIO_FLOOR_BYTES", 2048)
    monkeypatch.setattr(library_archive, "MAX_RATIO", 2)
    decoder = library_archive.zlib.decompressobj(31)
    expanded = 0
    class CountOutput:
        def __getattr__(self, name):
            return getattr(decoder, name)
        def decompress(self, data, max_length):
            nonlocal expanded
            chunk = decoder.decompress(data, max_length)
            expanded += len(chunk)
            return chunk
    monkeypatch.setattr(library_archive.zlib, "decompressobj", lambda _: CountOutput())
    refuse_before_write(path, "compression ratio")
    assert expanded == 2048


def test_tar_payload_cap_stops_at_header(tmp_path, monkeypatch, refuse_before_write):
    path = _write_tar(tmp_path / "a.tgz", [("repeat", bytes(8192))])
    original = library_archive._TarStream.read
    reads = []
    def track(stream, size):
        reads.append(size)
        return original(stream, size)
    monkeypatch.setattr(library_archive._TarStream, "read", track)
    refuse_before_write(path, "expanded byte limit", max_expanded=1024)
    assert reads == [tarfile.BLOCKSIZE]


def test_tar_multiple_chunks_at_exact_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(library_archive, "CHUNK", 4096)
    payload = random.Random(0).randbytes(150_000)
    path = _write_tar(tmp_path / "inputs.TAR.GZ", [("tree/input", payload), ("empty", b"")])
    digest = _extract(path, tmp_path, max_members=2, max_member=len(payload), max_expanded=len(payload))
    assert digest == sha256(path.read_bytes()).hexdigest()
    assert (tmp_path / "out/tree/input").read_bytes() == payload
    assert (tmp_path / "out/empty").read_bytes() == b""


def test_tar_refuses_archive_symlink(tmp_path, refuse_before_write):
    archive = _write_tar(tmp_path / "a.tgz", [("ok", b"1")])
    linked = tmp_path / "link.tar.gz"
    try:
        linked.symlink_to(archive)
    except OSError:
        pytest.skip("this host cannot create symlinks")
    refuse_before_write(linked, "non-symlink")


@pytest.mark.parametrize("damage", ["gzip-crc", "gzip-truncated", "gzip-trailing", "tar-body", "tar-end", "tar-padding"])
def test_tar_integrity_preflight(tmp_path, damage, refuse_before_write):
    path = _write_tar(tmp_path / "a.tgz", [("ok", b"1")])
    data = bytearray(path.read_bytes())
    if damage == "gzip-crc":
        data[-8] ^= 1
    elif damage == "gzip-truncated":
        del data[-4:]
    elif damage == "gzip-trailing":
        data += b"unused"
    else:
        raw = gzip.decompress(data)
        broken = {"tar-body": raw[:513], "tar-end": raw[:1536], "tar-padding": raw + b"unexpected"}
        data = gzip.compress(broken[damage])
    path.write_bytes(data)
    refuse_before_write(path, "gzip|tar")


@pytest.mark.parametrize("name", ["/abs.umc", "../up.umc", "a\\b.umc", "c:evil.umc"])
def test_archive_refuses_unsafe_member_names(tmp_path, name):
    # On Windows zipfile rewrites a backslash when it writes a name, so put it back in the bytes.
    stored = name.replace("\\", "|")
    path = _write_zip(tmp_path / "a.zip", [(stored, b"x")])
    path.write_bytes(path.read_bytes().replace(stored.encode(), name.encode()))
    with pytest.raises(LibraryError, match="unsafe member"):
        _extract(path, tmp_path)


def test_archive_refuses_symlink_member(tmp_path):
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w") as archive:
        link = zipfile.ZipInfo("link.umc")
        link.external_attr = 0o120777 << 16
        archive.writestr(link, "target")
    with pytest.raises(LibraryError, match="symlink"):
        _extract(path, tmp_path)


def test_archive_refuses_case_collisions(tmp_path):
    with pytest.raises(LibraryError, match="case-colliding"):
        _extract(_write_zip(tmp_path / "a.zip", [("A.umc", b"1"), ("a.UMC", b"2")]), tmp_path)


def test_archive_refuses_count_and_expansion_caps(tmp_path):
    path = _write_zip(tmp_path / "a.zip", [("a.umc", b"1"), ("b.umc", b"2")])
    with pytest.raises(LibraryError, match="member-count"):
        _extract(path, tmp_path, max_members=1)
    with pytest.raises(LibraryError, match="expanded byte limit"):
        _extract(path, tmp_path, max_expanded=1)
    with pytest.raises(LibraryError, match="byte limit"):
        _extract(path, tmp_path, max_member=0)


def test_archive_refuses_encrypted_member(tmp_path):
    path = _write_zip(tmp_path / "a.zip", [("a.umc", b"secret")])
    data = bytearray(path.read_bytes())
    for marker, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        index = data.index(marker)
        data[index + offset] |= 1
    path.write_bytes(data)
    with pytest.raises(LibraryError, match="encrypted"):
        _extract(path, tmp_path)


def test_archive_refuses_implausible_compression_ratio(tmp_path):
    path = _write_zip(tmp_path / "a.zip", [("bomb.umc", b"\0" * (8 * 1024 * 1024))], compression=zipfile.ZIP_DEFLATED)
    with pytest.raises(LibraryError, match="compression ratio"):
        _extract(path, tmp_path)


def test_archive_refuses_non_zip_and_wrong_suffix(tmp_path):
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    with pytest.raises(LibraryError, match="not a readable zip"):
        _extract(bad, tmp_path)
    other = tmp_path / "a.tar"
    other.write_bytes(b"x")
    with pytest.raises(LibraryError, match="regular non-symlink .zip"):
        _extract(other, tmp_path)


def test_cli_plan_then_import_with_defaults(tmp_path, capsys):
    tree = _modules(tmp_path / "tree")
    archive = _zip(tree, tmp_path / "Library.zip")
    store = tmp_path / "store"
    assert cli.main(["library-import", "--store", str(store), "--archive", str(archive), "--library-id", "mine", "--origin", "user", "--plan"]) == 0
    assert json.loads(capsys.readouterr().out)["plan"] is True
    assert not store.exists()
    assert cli.main(["library-import", "--store", str(store), "--archive", str(archive), "--library-id", "mine", "--origin", "user"]) == 0
    assert json.loads(capsys.readouterr().out)["version"].startswith("content-")
    with pytest.raises(SystemExit):
        cli.main(["library-import", "--store", str(store), "--tree", str(tree), "--archive", str(archive), "--library-id", "mine", "--origin", "user"])


def test_library_refuses_a_junction_in_the_input_tree(tmp_path, monkeypatch):
    tree = _modules(tmp_path / "tree")
    monkeypatch.setattr(Path, "is_junction", lambda path: path == tree / "bin")
    with pytest.raises(LibraryError, match="junction"):
        _import(AssetStore(tmp_path / "store", create=True), tree)
