from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Callable, Mapping
from unittest.mock import MagicMock, patch
import zipfile

from simpl_uploader.result import UploadResult

HOST = "192.0.2.10"
PORT = 22
SLOT = 1
TARGET_ID = "lab/scenario-probe-fixture"
TARGET_PROFILE = "crestron/cp4n/logic-micro-v1"
PROJECT_ID = "example/tests/scenario-probe"
IDENTITY_SHA256 = "2" * 64
HOST_KEY = {"type": "ssh-ed25519", "sha256": "3" * 64}

#: What the scripted processor's `progcomments` reports, so a bound probe matches the fixture slot.
RUNNING_COMPILED_ON = "8/6/2026 12:00 AM"
ROLLBACK_COMPILED_ON = "1/1/2000 12:00 AM"

SOURCE_SHA256 = "a" * 64
SOURCE_PATH = "chain-or-not.smw"

VENDOR_SIG_BYTES = b"fixture-vendor-emitted-signal-table"
VENDOR_SIG_SHA256 = sha256(VENDOR_SIG_BYTES).hexdigest()


def _lpz(path: Path, compiled_on: str) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("boot.bt", f"CompileDateTime={compiled_on}\r\n")
        archive.writestr("app/Program.dat", "fixture")
    return path


def _digest(path: Path) -> tuple[str, int]:
    raw = path.read_bytes()
    return sha256(raw).hexdigest(), len(raw)


def _vendor_attestation(
    lock: Any,
    *,
    entrypoint: str,
    source_sha256: str,
    package_stem: str,
    package_sha256: str,
    package_bytes: int,
    signal_table: Any = "attested",
) -> dict[str, Any]:
    if signal_table == "attested":
        signal_table = {
            "name": f"{package_stem}.sig",
            "bytes": len(VENDOR_SIG_BYTES),
            "sha256": VENDOR_SIG_SHA256,
            "agreed_across_runs": True,
            "settable_markers_verified": False,
        }
    document_tail = (
        {} if signal_table is None else {"signal_table": dict(signal_table)}
    )
    return {
        **document_tail,
        "schema_version": "simpl-compiler.ide-package/v1",
        "success": True,
        "provider": "ide",
        "project": {
            "project_id": lock.project_id,
            "project_sha256": lock.project_sha256,
            "lock_sha256": lock.sha256,
            "target_profile": lock.target_profile,
            "entrypoint": entrypoint,
            "source_sha256": source_sha256,
        },
        "package": {
            "schema_version": "simplwin.hybrid-package/v1",
            "stem": package_stem,
            "sha256": package_sha256,
            "bytes": package_bytes,
            "splus_layer": {
                "declared_instances": 2,
                "emitted_records": 2,
                "deficit": 0,
                "complete": True,
            },
        },
        "determinism": {"accepted": True, "diagnostics": []},
        "splus_completeness": {
            "exact": True,
            "expected_instances": 2,
            "emitted_instances": 2,
        },
        "claims": {
            "splus_expectation_is_exact": True,
            "runtime_behavior_verified": False,
            "processor_load_verified": False,
        },
        "runs": {"attested": "d" * 64, "corroborating": "e" * 64},
    }


def deployment(
    tmp_path: Path,
    *,
    source_sha256: str = SOURCE_SHA256,
    source_path: str = SOURCE_PATH,
    host: str = HOST,
    port: int = PORT,
    slot: int = SLOT,
    allowed_slots: tuple[int, ...] = (SLOT,),
    running_compiled_on: str = RUNNING_COMPILED_ON,
    classification: str = "lab",
    runtime_truth_table_required: bool = False,
    sources: Mapping[str, str] | None = None,
    build_entrypoint: str | None = None,
    build_source_sha256: str | None = None,
    ide: bool = False,
    vendor_signal_table: Any = "attested",
    upload: Callable[..., UploadResult] | None = None,
    mutate: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    from simpl_uploader import transaction as transaction_module

    locked_sources = dict(sources) if sources else {source_path: source_sha256}
    build_entrypoint = build_entrypoint or source_path
    build_source_sha256 = build_source_sha256 or locked_sources[build_entrypoint]

    root = tmp_path / f"deploy-{sha256(str(tmp_path).encode()).hexdigest()[:8]}"
    root.mkdir(parents=True, exist_ok=True)
    new_lpz = _lpz(root / "program.lpz", running_compiled_on)
    rollback_lpz = _lpz(root / "rollback.lpz", ROLLBACK_COMPILED_ON)
    lpz_sha256, lpz_bytes = _digest(new_lpz)
    rollback_sha256, _ = _digest(rollback_lpz)

    policy_path = root / "target-policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "schema_version": "simplwin.target-policy/v1",
                "target_id": TARGET_ID,
                "target_profile": TARGET_PROFILE,
                "endpoint": {"host": host, "port": port},
                "identity_sha256": IDENTITY_SHA256,
                "classification": classification,
                "allowed_slots": list(allowed_slots),
                "transactional_deploy": True,
                "runtime_truth_table_required": runtime_truth_table_required,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    policy_sha256, _ = _digest(policy_path)

    lock_document = {
        "schema_version": "simplwin.lock/v1",
        "project_id": PROJECT_ID,
        "project_sha256": "b" * 64,
        "target_profile": TARGET_PROFILE,
        "snapshots": [],
        "assets": [
            {"asset_id": "fixture/target-policy", "version": "v1", "sha256": policy_sha256},
            {"asset_id": "fixture/rollback-lpz", "version": "v1", "sha256": rollback_sha256},
        ],
        "overrides": {},
        "sources": dict(locked_sources),
        "created_utc": "2000-01-01T00:00:00Z",
    }
    lock_path = root / "simplwin.lock.json"
    lock_path.write_text(json.dumps(lock_document, sort_keys=True), encoding="utf-8")

    from simplwin_project import ProjectLock

    lock = ProjectLock.load(lock_path)
    build_result_path = root / "compile-result.json"
    if ide:
        build_result_path.write_text(
            json.dumps(
                _vendor_attestation(
                    lock,
                    entrypoint=build_entrypoint,
                    source_sha256=build_source_sha256,
                    package_stem=new_lpz.stem,
                    package_sha256=lpz_sha256,
                    package_bytes=lpz_bytes,
                    signal_table=vendor_signal_table,
                ),
                sort_keys=True,
            ),
            encoding="utf-8",
        )
    else:
        build_result_path.write_text(
            json.dumps(
                {
                    "schema_version": "simpl-compiler.project-result/v1",
                    "success": True,
                    "operation": "program.compile.native",
                    "provider": "cleanroom-native",
                    "project": {
                        "project_id": lock.project_id,
                        "project_sha256": lock.project_sha256,
                        "lock_sha256": lock.sha256,
                        "target_profile": lock.target_profile,
                        "entrypoint": build_entrypoint,
                        "source_sha256": build_source_sha256,
                    },
                    "artifacts": [
                        {"name": new_lpz.name, "sha256": lpz_sha256, "bytes": lpz_bytes}
                    ],
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )

    from simpl_uploader.tests._installed import members, slot_client

    def _upload(lpz_path, *args, **kwargs) -> UploadResult:
        kwargs["session"].files = members(lpz_path)
        digest, size = _digest(Path(lpz_path))
        result = UploadResult(success=True)
        result.slot = kwargs.get("slot", slot)
        result.host_key_verified = True
        result.local_sha256 = digest
        result.local_bytes = size
        result.staged_sha256 = digest
        result.staged_bytes = size
        result.program_sha256 = digest
        result.program_bytes = size
        result.program_path = "/simpl/app01/program.lpz"
        result.sftp_path = "/tmp/program.lpz"
        result.compiled_on_local = running_compiled_on
        result.compiled_on_remote = running_compiled_on
        return result

    patches = (
        patch.dict("os.environ", SIMPLWIN_SESSION_LEASE_DIR=str(root / "leases"),
                   SIMPLWIN_AUTH_LEDGER_DIR=str(root / "auth-ledger")),
        patch.object(transaction_module, "open_ssh", return_value=slot_client(rollback_lpz)),
        patch.object(
            transaction_module,
            "capture_target_identity_on_client",
            return_value={"identity_sha256": IDENTITY_SHA256, "host_key": HOST_KEY},
        ),
        patch.object(
            transaction_module,
            "_run_progcomments",
            return_value=f"Compiled On: {ROLLBACK_COMPILED_ON}\r\n",
        ),
    )
    for item in patches:
        item.start()
    try:
        deployed = transaction_module.deploy_transactional(
            lpz_path=new_lpz,
            build_result_path=build_result_path,
            lock_path=lock_path,
            rollback_lpz_path=rollback_lpz,
            target_policy_path=policy_path,
            actor_id="agent/t5g",
            user="admin",
            password="sentinel",
            known_hosts=root / "known_hosts",
            slot=slot,
            upload_fn=upload or _upload,
        )
    finally:
        for item in reversed(patches):
            item.stop()

    document = deployed.to_dict()
    if mutate is not None:
        mutate(document)
    record_path = root / "deploy-record.json"
    record_path.write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
    return {
        "record": record_path,
        "lock": lock_path,
        "policy": policy_path,
        "build_result": build_result_path,
        "document": document,
        "root": root,
        "lpz": new_lpz,
        "lock_sha256": lock.sha256,
        "package_sha256": lpz_sha256,
        "compiled_on": running_compiled_on,
        "host": host,
        "port": port,
        "slot": slot,
    }


def binding(tmp_path: Path, **kwargs: Any) -> Any:
    from simplwin_scenario.deploy_binding import load_deploy_binding

    bench = deployment(tmp_path, **kwargs)
    return load_deploy_binding(
        bench["record"],
        lock_path=bench["lock"],
        target_policy_path=bench["policy"],
        build_result_path=bench["build_result"],
        source_sha256=kwargs.get("source_sha256", SOURCE_SHA256),
    )


def paths(bench: Mapping[str, Any]) -> dict[str, str]:
    return {
        "deploy_record": str(bench["record"]),
        "lock": str(bench["lock"]),
        "target_policy": str(bench["policy"]),
        "build_result": str(bench["build_result"]),
    }
