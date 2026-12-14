from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import stat

import pytest

from simplwin_assets.models import AssetRef, AssetSnapshot, canonical_json
from simplwin_assets.store import AssetStore

from simpl_compiler.dataset import snapshot as snapshot_module
from simpl_compiler.dataset.records import RecordLimits
from simpl_compiler.dataset.snapshot import (
    DATASET_ROLES,
    TIO_ROLES,
    DATASET_SNAPSHOT_REPORT_FIELDS,
    DATASET_VALIDATION_REPORT_FIELDS,
    IODEV_ROLE,
    REQUIRED_VALIDATION_GATES,
    SYMLIB2_ROLE,
    SYMLIB_ROLE,
    VALIDATION_SCHEMA,
    DatasetSnapshot,
    DatasetSnapshotError,
    _sanitized_validation,
)


def _catalog(object_type: str, release: str = "9001") -> bytes:
    return (
        b"; synthetic clean-room catalog\r\n"
        b"[BEGIN]\r\nObjTp=Header\r\nRelease=" + release.encode() + b"\r\n[END]\r\n"
        b"[BEGIN]\r\nObjTp=" + object_type.encode() + b"\r\nCode=7\r\n[END]\r\n"
    )


SYMLIB_BYTES = _catalog("Symbol")
IODEV_BYTES = _catalog("IoDevice")
EXTRA_BYTES = _catalog("Symbol", release="9001") + b"[BEGIN]\r\nObjTp=Symbol\r\nCode=8\r\n[END]\r\n"


def _import(store: AssetStore, source: Path, *, asset_id: str, logical_path: str):
    return store.import_file(
        source,
        asset_id=asset_id,
        version="1",
        kind="database",
        logical_path=logical_path,
        source_uri="file:///synthetic/clean-room",
        license_class="public",
        distribution="full-mirror",
        media_type="text/plain",
    )


GATES = {"integrity": "passed", "provenance": "passed", "license": "passed"}


def _store_with(
    tmp_path: Path,
    roles: dict[str, tuple[str, bytes]],
    *,
    compatibility: dict[str, str] | None = None,
    state: str = "validated",
    gates: dict[str, str] | None = GATES,
) -> tuple[AssetStore, AssetSnapshot]:
    """``gates=None`` leaves the snapshot unvalidated so a test can prove the loader refuses it."""

    store = AssetStore(tmp_path / "registry", create=True)
    references = []
    for name, (logical_path, data) in roles.items():
        source = tmp_path / f"{name}.src"
        source.write_bytes(data)
        descriptor = _import(
            store,
            source,
            asset_id=f"crestron/database/{name}",
            logical_path=logical_path,
        )
        references.append(
            AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
        )
    snapshot = AssetSnapshot(
        "crestron/programming-assets",
        "2026.07.27",
        tuple(references),
        state=state,
        compatibility=dict(compatibility or {}),
    )
    store.create_snapshot(snapshot)
    if gates is not None:
        store.mark_validated(snapshot.snapshot_id, snapshot.version, gates)
    return store, snapshot


def _complete(tmp_path: Path, **kwargs) -> tuple[AssetStore, AssetSnapshot]:
    return _store_with(
        tmp_path,
        {
            "symlib": ("Programming/symlib.tio", SYMLIB_BYTES),
            "iodev": ("Programming/iodev.tio", IODEV_BYTES),
        },
        **kwargs,
    )


def test_required_roles_resolve_load_and_report_sanitized_identity(
    tmp_path: Path,
) -> None:
    store, snapshot = _complete(tmp_path, compatibility={"release": "9001"})
    dataset = DatasetSnapshot(store, snapshot)

    assert dataset.roles() == (SYMLIB_ROLE, IODEV_ROLE)
    assert dataset.has_role(SYMLIB_ROLE) and not dataset.has_role(SYMLIB2_ROLE)
    assert dataset.declared_release == "9001"
    assert dataset.snapshot_sha256 == sha256(
        canonical_json(snapshot.to_dict())
    ).hexdigest()

    document = dataset.load(SYMLIB_ROLE)
    assert document.sha256 == sha256(SYMLIB_BYTES).hexdigest()
    assert document.byte_count == len(SYMLIB_BYTES)
    assert dataset.read_bytes(IODEV_ROLE) == IODEV_BYTES

    report = dataset.report()
    assert set(report) == set(DATASET_SNAPSHOT_REPORT_FIELDS)
    assert report["snapshot_id"] == "crestron/programming-assets"
    assert report["snapshot_version"] == "2026.07.27"
    assert report["snapshot_state"] == "validated"
    assert set(report["validation"]) == set(DATASET_VALIDATION_REPORT_FIELDS)
    assert report["validation"]["gates"] == GATES
    assert report["validation"]["sha256"] == sha256(
        canonical_json(store.validation_report(snapshot.snapshot_id, snapshot.version))
    ).hexdigest()
    assert [asset["role"] for asset in report["assets"]] == [SYMLIB_ROLE, IODEV_ROLE]
    assert report["assets"][0] == {
        "role": SYMLIB_ROLE,
        "asset_id": "crestron/database/symlib",
        "asset_version": "1",
        "logical_path": "Programming/symlib.tio",
        "sha256": sha256(SYMLIB_BYTES).hexdigest(),
        "byte_count": len(SYMLIB_BYTES),
    }


def test_report_carries_no_physical_path_or_record_content(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    serialized = json.dumps(DatasetSnapshot(store, snapshot).report())

    for leaked in (
        str(tmp_path),
        str(store.root),
        "blobs",
        "registry.sqlite3",
        "file:///synthetic/clean-room",
        "ObjTp",
        "IoDevice",
        "Release",
    ):
        assert leaked not in serialized


def test_the_optional_second_symbol_role_is_accepted(tmp_path: Path) -> None:
    store, snapshot = _store_with(
        tmp_path,
        {
            "symlib": ("Programming/symlib.tio", SYMLIB_BYTES),
            "iodev": ("Programming/iodev.tio", IODEV_BYTES),
            "symlib2": ("Programming/symlib2.tio", EXTRA_BYTES),
        },
    )
    dataset = DatasetSnapshot(store, snapshot)

    assert dataset.roles() == TIO_ROLES
    assert dataset.asset(SYMLIB2_ROLE).logical_path == "Programming/symlib2.tio"
    assert len(dataset.load(SYMLIB2_ROLE).records) == 3


def test_unrelated_snapshot_assets_are_ignored(tmp_path: Path) -> None:
    store, snapshot = _store_with(
        tmp_path,
        {
            "symlib": ("Programming/symlib.tio", SYMLIB_BYTES),
            "iodev": ("Programming/iodev.tio", IODEV_BYTES),
            "other": ("Programming/unrelated.tio", b"[BEGIN]\r\nA=1\r\n[END]\r\n"),
        },
    )
    assert DatasetSnapshot(store, snapshot).roles() == (SYMLIB_ROLE, IODEV_ROLE)


@pytest.mark.parametrize(
    ("roles", "match"),
    (
        (
            {"iodev": ("Programming/iodev.tio", IODEV_BYTES)},
            "missing required dataset roles: symlib",
        ),
        (
            {"symlib": ("Programming/symlib.tio", SYMLIB_BYTES)},
            "missing required dataset roles: iodev",
        ),
        (
            {
                "symlib": ("Programming/SymLib.tio", SYMLIB_BYTES),
                "iodev": ("Programming/iodev.tio", IODEV_BYTES),
                "duplicate": ("Programming/symlib.tio", EXTRA_BYTES),
            },
            "more than one asset for role symlib",
        ),
        (
            {
                "symlib": ("programming/symlib.tio/nested.tio", SYMLIB_BYTES),
                "iodev": ("Programming/iodev.tio", IODEV_BYTES),
            },
            "missing required dataset roles: symlib",
        ),
    ),
)
def test_wrong_logical_roles_fail_closed(
    tmp_path: Path, roles: dict[str, tuple[str, bytes]], match: str
) -> None:
    store, snapshot = _store_with(tmp_path, roles)
    with pytest.raises(DatasetSnapshotError, match=match):
        DatasetSnapshot(store, snapshot)


def test_role_paths_match_case_insensitively(tmp_path: Path) -> None:
    store, snapshot = _store_with(
        tmp_path,
        {
            "symlib": ("PROGRAMMING/SYMLIB.TIO", SYMLIB_BYTES),
            "iodev": ("Programming/IoDev.tio", IODEV_BYTES),
        },
    )
    dataset = DatasetSnapshot(store, snapshot)
    assert dataset.asset(SYMLIB_ROLE).logical_path == "PROGRAMMING/SYMLIB.TIO"


def test_snapshot_digest_binding_detects_drift(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    digest = sha256(canonical_json(snapshot.to_dict())).hexdigest()

    DatasetSnapshot(store, snapshot, expected_snapshot_sha256=digest)
    with pytest.raises(DatasetSnapshotError, match="canonical digest drift"):
        DatasetSnapshot(store, snapshot, expected_snapshot_sha256="0" * 64)


def test_a_supplied_snapshot_must_match_the_registered_one(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    for tampered in (
        AssetSnapshot(
            snapshot.snapshot_id,
            snapshot.version,
            tuple(
                AssetRef(reference.asset_id, reference.version, "0" * 64)
                if reference.asset_id.endswith("symlib")
                else reference
                for reference in snapshot.assets
            ),
            state=snapshot.state,
            created_utc=snapshot.created_utc,
        ),
        AssetSnapshot(
            snapshot.snapshot_id,
            snapshot.version,
            snapshot.assets,
            state="candidate",
            created_utc=snapshot.created_utc,
        ),
    ):
        with pytest.raises(DatasetSnapshotError, match="registered immutable snapshot"):
            DatasetSnapshot(store, tampered)


def test_an_unregistered_snapshot_fails_closed(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    absent = AssetSnapshot(
        snapshot.snapshot_id,
        "2026.07.28",
        (*snapshot.assets, AssetRef("crestron/database/ghost", "1", "0" * 64)),
        state="candidate",
    )
    with pytest.raises(DatasetSnapshotError, match="not registered in this asset store"):
        DatasetSnapshot(store, absent)


def test_a_retired_snapshot_is_refused(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path, state="retired")

    with pytest.raises(DatasetSnapshotError, match="retired"):
        DatasetSnapshot(store, snapshot)


def test_a_snapshot_without_validation_evidence_is_refused(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path, gates=None)

    with pytest.raises(DatasetSnapshotError, match="no immutable validation report"):
        DatasetSnapshot(store, snapshot)

    store.mark_validated(snapshot.snapshot_id, snapshot.version, GATES)
    assert DatasetSnapshot(store, snapshot).validation["gates"] == GATES


def test_a_candidate_snapshot_with_evidence_still_loads(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path, state="candidate")
    dataset = DatasetSnapshot(store, snapshot)

    assert dataset.snapshot_state == "candidate"
    assert dataset.roles() == (SYMLIB_ROLE, IODEV_ROLE)


def _validation(**overrides: object) -> dict[str, object]:
    document: dict[str, object] = {
        "schema_version": VALIDATION_SCHEMA,
        "snapshot_id": "crestron/programming-assets",
        "version": "2026.07.27",
        "snapshot_sha256": "a" * 64,
        "gates": {gate: "passed" for gate in REQUIRED_VALIDATION_GATES},
        "validated_utc": "2026-07-27T00:00:00Z",
    }
    document.update(overrides)
    return document


def test_validation_evidence_must_bind_the_snapshot_and_required_gates() -> None:
    accepted = _sanitized_validation(_validation(), "a" * 64)
    assert set(accepted) == set(DATASET_VALIDATION_REPORT_FIELDS)
    assert accepted["gates"] == {gate: "passed" for gate in REQUIRED_VALIDATION_GATES}

    for report, match in (
        (None, "no immutable validation report"),
        (_validation(schema_version="other/v1"), "unsupported schema"),
        (_validation(snapshot_sha256="b" * 64), "different snapshot digest"),
        (_validation(gates={}), "declares no gates"),
        (_validation(gates={"integrity": "passed"}), "missing required gates"),
        (
            _validation(
                gates={
                    "integrity": "passed",
                    "provenance": "failed",
                    "license": "passed",
                }
            ),
            "gate provenance is not accepted",
        ),
        (
            _validation(gates={"Integrity": "passed", "provenance": "passed", "license": "passed"}),
            "gate name is not normalized",
        ),
        (_validation(validated_utc="whenever"), "no usable timestamp"),
    ):
        with pytest.raises(DatasetSnapshotError, match=match):
            _sanitized_validation(report, "a" * 64)


def test_a_not_applicable_gate_result_is_accepted() -> None:
    report = _sanitized_validation(
        _validation(
            gates={
                "integrity": "passed",
                "provenance": "passed",
                "license": "not-applicable",
            }
        ),
        "a" * 64,
    )
    assert report["gates"]["license"] == "not-applicable"


def test_a_symlinked_blob_fails_closed(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    blob = store.blob_path(sha256(SYMLIB_BYTES).hexdigest())
    elsewhere = tmp_path / "elsewhere.tio"
    elsewhere.write_bytes(SYMLIB_BYTES)
    blob.chmod(0o600)  # Windows will not unlink a read-only file
    blob.unlink()
    blob.symlink_to(elsewhere)

    with pytest.raises(DatasetSnapshotError, match="regular non-symlink"):
        DatasetSnapshot(store, snapshot)


def test_a_missing_blob_fails_closed(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    blob = store.blob_path(sha256(IODEV_BYTES).hexdigest())
    blob.chmod(0o600)  # Windows will not unlink a read-only file
    blob.unlink()

    with pytest.raises(DatasetSnapshotError, match="no readable blob"):
        DatasetSnapshot(store, snapshot)


def test_blob_size_and_content_drift_fail_closed(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    blob = store.blob_path(sha256(SYMLIB_BYTES).hexdigest())
    blob.chmod(stat.S_IRUSR | stat.S_IWUSR)

    blob.write_bytes(SYMLIB_BYTES + b"[BEGIN]\r\nA=1\r\n[END]\r\n")
    with pytest.raises(DatasetSnapshotError, match="size disagrees"):
        DatasetSnapshot(store, snapshot)

    # Same length, different bytes: only the digest can catch this one.
    swapped = bytearray(SYMLIB_BYTES)
    swapped[-4] = swapped[-4] ^ 0x20
    blob.write_bytes(bytes(swapped))
    dataset = DatasetSnapshot(store, snapshot)
    with pytest.raises(DatasetSnapshotError, match="failed verification"):
        dataset.read_bytes(SYMLIB_ROLE)
    with pytest.raises(DatasetSnapshotError, match="failed verification"):
        dataset.load(SYMLIB_ROLE)


def test_a_race_between_lstat_and_open_is_redacted_to_the_os_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, snapshot = _complete(tmp_path)
    dataset = DatasetSnapshot(store, snapshot)

    def _vanished(*_args: object, **_kwargs: object) -> bytes:
        raise OSError(2, "No such file or directory")

    monkeypatch.setattr(snapshot_module, "read_verified", _vanished)

    with pytest.raises(
        DatasetSnapshotError, match="No such file or directory"
    ) as excinfo:
        dataset.read_bytes(SYMLIB_ROLE)
    assert str(tmp_path) not in str(excinfo.value)
    assert "blobs" not in str(excinfo.value)


def test_unknown_roles_and_oversized_declared_assets_fail_closed(
    tmp_path: Path,
) -> None:
    store, snapshot = _complete(tmp_path)
    dataset = DatasetSnapshot(store, snapshot)
    with pytest.raises(DatasetSnapshotError, match="no role"):
        dataset.asset("cfg")

    bounded = DatasetSnapshot(
        store, snapshot, limits=RecordLimits(max_bytes=len(SYMLIB_BYTES) - 1)
    )
    with pytest.raises(DatasetSnapshotError, match="byte ceiling"):
        bounded.load(SYMLIB_ROLE)


def test_open_reads_the_store_read_only(tmp_path: Path) -> None:
    store, snapshot = _complete(tmp_path)
    dataset = DatasetSnapshot.open(store.root, snapshot.snapshot_id, snapshot.version)

    assert dataset.roles() == (SYMLIB_ROLE, IODEV_ROLE)
    with pytest.raises(DatasetSnapshotError, match="asset store refused access"):
        DatasetSnapshot.open(store.root, snapshot.snapshot_id, "9.9.9")
    with pytest.raises(DatasetSnapshotError, match="asset store refused access"):
        DatasetSnapshot.open(tmp_path / "absent", snapshot.snapshot_id, "1")


CFG_ROLE_BYTES = (
    b"[General]\r\nNumMethods=1\r\nVersion=3\r\n"
    b"[BEGIN]\r\nLead\r\nAlpha.Beta = Head(1)\r\n[END]\r\n"
)
SHARED_OUTS_BYTES = b"[General]\r\nNumMethods=0\r\nVersion=1\r\n"


def _with_cfg(tmp_path: Path, **kwargs) -> tuple[AssetStore, AssetSnapshot]:
    return _store_with(
        tmp_path,
        {
            "symlib": ("Programming/symlib.tio", SYMLIB_BYTES),
            "iodev": ("Programming/iodev.tio", IODEV_BYTES),
            "compparm": ("Programming/cfg/COMPPARM.CFG", CFG_ROLE_BYTES),
            "rlcpouts": ("Programming/cfg/rlcpouts.cfg", SHARED_OUTS_BYTES),
            "logosouts": ("Programming/cfg/LogosOuts.cfg", SHARED_OUTS_BYTES),
        },
        **kwargs,
    )


def test_cfg_roles_resolve_and_parse_through_the_cfg_dialect(tmp_path: Path) -> None:
    from simpl_compiler.dataset.snapshot import (
        PARM_BASE_ROLE,
    )

    store, snapshot = _with_cfg(tmp_path)
    dataset = DatasetSnapshot(store, snapshot)

    assert set(dataset.roles()) < set(DATASET_ROLES)
    assert len(DATASET_ROLES) == len(TIO_ROLES) + 10
    document = dataset.load_cfg(PARM_BASE_ROLE)
    assert document.sha256 == sha256(CFG_ROLE_BYTES).hexdigest()
    assert len(document.methods) == 1
    with pytest.raises(DatasetSnapshotError, match="must be read with load_cfg"):
        dataset.load(PARM_BASE_ROLE)
    with pytest.raises(DatasetSnapshotError, match="not a CFG role"):
        dataset.load_cfg(SYMLIB_ROLE)


def test_two_logical_roles_over_one_blob_keep_separate_identities(
    tmp_path: Path,
) -> None:
    from simpl_compiler.dataset.snapshot import OUTS_G5_ROLE, OUTS_G6_ROLE

    store, snapshot = _with_cfg(tmp_path)
    dataset = DatasetSnapshot(store, snapshot)

    five = dataset.asset(OUTS_G5_ROLE)
    six = dataset.asset(OUTS_G6_ROLE)
    assert five.sha256 == six.sha256
    assert five.role != six.role
    assert five.asset_id != six.asset_id
    assert dataset.load_cfg(OUTS_G5_ROLE).sha256 == dataset.load_cfg(
        OUTS_G6_ROLE
    ).sha256
    report = dataset.report()
    roles = [asset["role"] for asset in report["assets"]]
    assert roles.count(OUTS_G5_ROLE) == 1 and roles.count(OUTS_G6_ROLE) == 1


def test_cfg_documents_cache_on_role_digest_limits_and_policy(
    tmp_path: Path,
) -> None:
    from simpl_compiler.dataset.cfg import (
        CfgDocumentationEntry,
        CfgDocumentationPolicy,
        DOC_ANOMALY_BANNER,
    )
    from simpl_compiler.dataset.snapshot import OUTS_G5_ROLE, OUTS_G6_ROLE

    store, snapshot = _with_cfg(tmp_path)
    dataset = DatasetSnapshot(store, snapshot)

    first = dataset.load_cfg(OUTS_G5_ROLE)
    assert dataset.load_cfg(OUTS_G5_ROLE) is first
    assert dataset.load_cfg(OUTS_G6_ROLE) is not first
    policy = CfgDocumentationPolicy(
        entries=(CfgDocumentationEntry(DOC_ANOMALY_BANNER, "a" * 64),)
    )
    assert dataset.load_cfg(OUTS_G5_ROLE, documentation=policy) is not first


def test_cfg_byte_ceiling_is_separate_from_the_record_ceiling(
    tmp_path: Path,
) -> None:
    from simpl_compiler.dataset.cfg import CfgLimits
    from simpl_compiler.dataset.snapshot import PARM_BASE_ROLE

    store, snapshot = _with_cfg(tmp_path)
    bounded = DatasetSnapshot(
        store, snapshot, cfg_limits=CfgLimits(max_bytes=len(CFG_ROLE_BYTES) - 1)
    )

    with pytest.raises(DatasetSnapshotError, match="byte ceiling"):
        bounded.read_bytes(PARM_BASE_ROLE)
    assert bounded.load(SYMLIB_ROLE).sha256 == sha256(SYMLIB_BYTES).hexdigest()
    with pytest.raises(DatasetSnapshotError, match="cfg_limits"):
        DatasetSnapshot(store, snapshot, cfg_limits=object())  # type: ignore[arg-type]


def test_cfg_cache_hit_still_reverifies_the_current_blob(tmp_path: Path) -> None:
    from simpl_compiler.dataset.snapshot import PARM_BASE_ROLE

    store, snapshot = _with_cfg(tmp_path)
    dataset = DatasetSnapshot(store, snapshot)

    first = dataset.load_cfg(PARM_BASE_ROLE)
    assert len(first.methods) == 1

    blob = store.blob_path(dataset.asset(PARM_BASE_ROLE).sha256)
    blob.chmod(0o644)
    blob.write_bytes(CFG_ROLE_BYTES + b"; mutated after first cache hit\r\n")

    with pytest.raises(DatasetSnapshotError, match="blob"):
        dataset.load_cfg(PARM_BASE_ROLE)


def test_cfg_read_race_and_drift_fail_closed(tmp_path: Path) -> None:
    from simpl_compiler.dataset.snapshot import PARM_BASE_ROLE

    store, snapshot = _with_cfg(tmp_path)
    dataset = DatasetSnapshot(store, snapshot)
    blob = store.blob_path(dataset.asset(PARM_BASE_ROLE).sha256)
    blob.chmod(0o644)
    blob.write_bytes(CFG_ROLE_BYTES + b"; changed\r\n")

    with pytest.raises(DatasetSnapshotError, match="blob"):
        dataset.load_cfg(PARM_BASE_ROLE)
