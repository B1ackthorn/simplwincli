from hashlib import md5, sha256
import json
from pathlib import Path
import stat
import zipfile

import pytest

from simpl_compiler import splus_library as libraries


def _document(payload: bytes = b"assembly") -> dict:
    return {
        "schema_version": libraries.LOCK_SCHEMA_VERSION,
        "simplsharp_libraries": [{
            "name": "Example", "container": "Example.clz", "container_sha256": "0" * 64,
            "main_assembly": "Example.dll", "members": [{
                "filename": "Example.dll", "sha256": sha256(payload).hexdigest(), "md5": md5(payload).hexdigest(),
            }],
        }],
    }


def _container(tmp_path: Path, payload: bytes = b"assembly", *, extra=None, symlink=False):
    path = tmp_path / "Example.clz"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("Example.dll")
        if symlink:
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, payload)
        if extra:
            archive.writestr(*extra)
    document = _document(payload)
    document["simplsharp_libraries"][0]["container_sha256"] = sha256(path.read_bytes()).hexdigest()
    return path, document


def _resolve(tmp_path: Path, document: dict, monkeypatch):
    monkeypatch.setattr(libraries, "read_public_types", lambda *_args, **_kwargs: ())
    return libraries.resolve_simplsharp_library(
        "Example", lock=libraries.SimplSharpLock.from_document(document),
        search_roots=[tmp_path], extract_root=tmp_path / "out",
    )


@pytest.mark.parametrize("field", ["container", "main_assembly", "member"])
@pytest.mark.parametrize("unsafe", ["../outside.dll", "/outside.dll", r"C:\outside.dll", "bad\x00.dll"])
def test_lock_filenames_cannot_name_paths(field: str, unsafe: str) -> None:
    document = _document()
    row = document["simplsharp_libraries"][0]
    if field == "member":
        row["members"][0]["filename"] = unsafe
    else:
        row[field] = unsafe
    with pytest.raises(libraries.SPlusLibraryError, match="flat filename"):
        libraries.SimplSharpLock.from_document(document)


def test_case_colliding_locked_members_are_refused() -> None:
    document = _document()
    members = document["simplsharp_libraries"][0]["members"]
    members.append({**members[0], "filename": "EXAMPLE.dll"})
    with pytest.raises(libraries.SPlusLibraryError, match="repeats member"):
        libraries.SimplSharpLock.from_document(document)


def test_nonhex_lock_digests_are_refused() -> None:
    document = _document()
    document["simplsharp_libraries"][0]["container_sha256"] = "z" * 64
    with pytest.raises(libraries.SPlusLibraryError, match="hexadecimal digest"):
        libraries.SimplSharpLock.from_document(document)


def test_duplicate_json_fields_are_not_silently_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "lock.json"
    path.write_text('{"schema_version":"first","schema_version":"second"}')
    with pytest.raises(libraries.SPlusLibraryError, match="repeats field"):
        libraries.SimplSharpLock.from_path(path)


def test_managed_lock_read_is_bounded(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(_document()))
    monkeypatch.setattr(libraries, "MAX_MANAGED_LOCK_BYTES", 16)
    with pytest.raises(libraries.SPlusLibraryError, match="byte limit"):
        libraries.SimplSharpLock.from_path(path)


def test_case_varied_literal_container_names_resolve(tmp_path: Path) -> None:
    path, document = _container(tmp_path)
    path.rename(tmp_path / "[Example].CLZ")
    document["simplsharp_libraries"][0]["container"] = "[example].clz"
    _, resolved, _ = libraries.resolve_locked_container(
        "Example", lock=libraries.SimplSharpLock.from_document(document), search_roots=[tmp_path],
    )
    assert resolved.name == "[Example].CLZ"


@pytest.mark.parametrize("limit", ["MAX_CONTAINER_BYTES", "MAX_RESOLUTION_BYTES", "MAX_SEARCH_ROOTS"])
def test_container_resolution_limits_are_named(tmp_path: Path, monkeypatch, limit: str) -> None:
    _, document = _container(tmp_path)
    monkeypatch.setattr(libraries, limit, 0)
    with pytest.raises(libraries.SPlusLibraryError, match="limit"):
        libraries.resolve_locked_container("Example", lock=libraries.SimplSharpLock.from_document(document), search_roots=[tmp_path])


@pytest.mark.parametrize("limit", ["MAX_MEMBER_BYTES", "MAX_EXTRACTED_BYTES", "MAX_ARCHIVE_MEMBERS"])
def test_archive_limits_refuse_before_any_assembly_is_written(tmp_path: Path, monkeypatch, limit: str) -> None:
    _, document = _container(tmp_path)
    monkeypatch.setattr(libraries, limit, 0)
    with pytest.raises(libraries.SPlusLibraryError, match="limit"):
        _resolve(tmp_path, document, monkeypatch)
    assert not (tmp_path / "out").exists()


def test_case_colliding_archive_members_refuse_before_extraction(tmp_path: Path, monkeypatch) -> None:
    _, document = _container(tmp_path, extra=("EXAMPLE.dll", b"competing"))
    with pytest.raises(libraries.SPlusLibraryError, match="case-colliding"):
        _resolve(tmp_path, document, monkeypatch)
    assert not (tmp_path / "out").exists()


def test_archive_symlink_member_is_refused(tmp_path: Path, monkeypatch) -> None:
    _, document = _container(tmp_path, symlink=True)
    with pytest.raises(libraries.SPlusLibraryError, match="unsafe"):
        _resolve(tmp_path, document, monkeypatch)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("existing", ["symlink", "different-file"])
def test_extraction_does_not_overwrite_or_follow_existing_outputs(tmp_path: Path, monkeypatch, existing: str) -> None:
    _, document = _container(tmp_path)
    output = tmp_path / "out"
    output.mkdir()
    outside = tmp_path / "outside.dll"
    outside.write_bytes(b"preserve")
    target = output / "Example.dll"
    if existing == "symlink":
        target.symlink_to(outside)
    else:
        target.write_bytes(b"preserve")
    with pytest.raises(libraries.SPlusLibraryError, match="already exists"):
        _resolve(tmp_path, document, monkeypatch)
    assert outside.read_bytes() == target.read_bytes() == b"preserve"


def test_identical_existing_assembly_is_reused_without_rewriting(tmp_path: Path, monkeypatch) -> None:
    _, document = _container(tmp_path)
    first = _resolve(tmp_path, document, monkeypatch)
    before = first.assemblies[0].stat()
    again = _resolve(tmp_path, document, monkeypatch)
    after = again.assemblies[0].stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
