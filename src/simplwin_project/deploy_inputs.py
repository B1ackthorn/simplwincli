from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore

DEPLOY_ROLE = "targets"
SNAPSHOT_CREATED_UTC = "2000-01-01T00:00:00Z"
MAX_VERSIONS = 99

INPUTS_INCOMPLETE = "ADOPT-DEPLOY-INPUTS-INCOMPLETE"
POLICY_INVALID = "ADOPT-DEPLOY-POLICY-INVALID"
PROFILE_MISMATCH = "ADOPT-DEPLOY-PROFILE-MISMATCH"
ROLLBACK_INVALID = "ADOPT-DEPLOY-ROLLBACK-INVALID"
TRUTH_TABLE_INVALID = "ADOPT-DEPLOY-TRUTH-TABLE-INVALID"
TRUTH_TABLE_REQUIRED = "ADOPT-DEPLOY-TRUTH-TABLE-REQUIRED"
NO_FREE_VERSION = "ADOPT-DEPLOY-NO-FREE-VERSION"


class DeployInputError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class DeployInputs:
    policy: Path
    rollback: Path
    truth_table: Path | None
    target_profile: str
    rollback_compiled_on: str

    def files(self) -> dict[str, tuple[Path, str, str]]:
        """Asset name to (file, kind, logical path), in the deploy-assets snapshot's order."""

        chosen = {
            "policy": (self.policy, "target-policy", "targets/target-policy.json"),
            "rollback": (self.rollback, "deploy-artifact", f"rollback/{self.rollback.name}"),
        }
        if self.truth_table is not None:
            chosen["truth-table"] = (self.truth_table, "runtime-scenario", f"scenarios/{self.truth_table.name}")
        return chosen


def _file(path: str | Path, suffix: str, code: str, label: str) -> Path:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file():
        raise DeployInputError(code, f"{label} is not a regular file")
    if candidate.suffix.casefold() != suffix:
        raise DeployInputError(code, f"{label} must be a {suffix} file")
    return candidate


def verify_deploy_inputs(
    *,
    target_policy: str | Path | None,
    rollback: str | Path | None,
    truth_table: str | Path | None = None,
) -> DeployInputs:
    from simpl_uploader import _validate_lpz_archive
    from simpl_uploader._transport import UploadError
    from simpl_uploader._truth_table import DigitalTruthTableScenario
    from simpl_uploader.transaction import TargetPolicy, _local_lpz_identity

    from .timer_profile import refuse_test_build_load

    if target_policy is None or rollback is None:
        raise DeployInputError(INPUTS_INCOMPLETE, "locking deploy inputs needs both the target policy and the rollback archive")
    policy_path = _file(target_policy, ".json", POLICY_INVALID, "target policy")
    try:
        policy = TargetPolicy.load(policy_path)
    except (OSError, ValueError) as exc:
        raise DeployInputError(POLICY_INVALID, str(exc)) from None
    rollback_path = _file(rollback, ".lpz", ROLLBACK_INVALID, "rollback archive")
    try:
        _validate_lpz_archive(rollback_path)
        identity = _local_lpz_identity(rollback_path)
        refuse_test_build_load(classification=policy.classification, archive=rollback_path)
    except UploadError as exc:
        raise DeployInputError(ROLLBACK_INVALID, exc.fail_reason) from None
    except (OSError, ValueError) as exc:
        raise DeployInputError(ROLLBACK_INVALID, str(exc)) from None
    if not identity["compiled_on"]:
        raise DeployInputError(ROLLBACK_INVALID, "rollback archive has no CompileDateTime identity")
    table_path = None
    if truth_table is not None:
        table_path = _file(truth_table, ".json", TRUTH_TABLE_INVALID, "runtime truth table")
        try:
            DigitalTruthTableScenario.load(table_path)
        except (OSError, ValueError) as exc:
            raise DeployInputError(TRUTH_TABLE_INVALID, str(exc)) from None
    elif policy.runtime_truth_table_required:
        raise DeployInputError(TRUTH_TABLE_REQUIRED, "the target policy requires a runtime truth table")
    return DeployInputs(policy_path, rollback_path, table_path, policy.target_profile, identity["compiled_on"])


def _digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _free_version(store: AssetStore, project_id: str, inputs: DeployInputs) -> tuple[str, bool]:
    from simplwin_assets.store import AssetNotFoundError

    snapshot_id = f"{project_id}/deploy-assets"
    wanted = {f"{project_id}/targets/{name}": _digest(path) for name, (path, _, _) in inputs.files().items()}
    for number in range(1, MAX_VERSIONS + 1):
        version = f"v{number}"
        try:
            existing = store.get_snapshot(snapshot_id, version)
        except AssetNotFoundError:
            existing = None
        if existing is not None:
            if {ref.asset_id: ref.sha256 for ref in existing.assets} == wanted:
                return version, True
            continue
        clash = False
        for asset_id, digest in wanted.items():
            try:
                clash = clash or store.get_asset(asset_id, version).sha256 != digest
            except AssetNotFoundError:
                continue
        if not clash:
            return version, False
    raise DeployInputError(NO_FREE_VERSION, f"no free deploy-assets version below v{MAX_VERSIONS}")


def lock_deploy_inputs(
    store: AssetStore, project_id: str, inputs: DeployInputs, gates: Mapping[str, str]
) -> dict[str, Any]:
    from simplwin_assets.store import AssetNotFoundError

    version, exists = _free_version(store, project_id, inputs)
    snapshot_id = f"{project_id}/deploy-assets"
    refs = []
    for name, (path, kind, logical) in inputs.files().items():
        asset_id = f"{project_id}/targets/{name}"
        try:
            descriptor = store.get_asset(asset_id, version)
        except AssetNotFoundError:
            descriptor = store.import_file(
                path, asset_id=asset_id, version=version, kind=kind, logical_path=logical,
                source_uri="file://simplwin-adopt", license_class="organization-licensed",
                distribution="full-mirror", metadata={},
            )
        refs.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    if not exists:
        store.create_snapshot(AssetSnapshot(snapshot_id, version, tuple(refs), state="validated", created_utc=SNAPSHOT_CREATED_UTC))
    store.mark_validated(snapshot_id, version, dict(gates))
    return {
        "role": DEPLOY_ROLE,
        "snapshot_id": snapshot_id,
        "version": version,
        "assets": len(refs),
        "target_profile": inputs.target_profile,
        "rollback_compiled_on": inputs.rollback_compiled_on,
        "files": {name: {"logical_path": logical, "sha256": ref.sha256} for (name, (_, _, logical)), ref in zip(inputs.files().items(), refs)},
    }
