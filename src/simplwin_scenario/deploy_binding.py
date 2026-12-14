"""Bind the running slot to the exact entrypoint through the committed transaction, package and build result."""

from __future__ import annotations

from simplwin_artifact.ide_publication import (
    IDE_PACKAGE_SCHEMA,
    IDE_PACKAGE_SCHEMAS,
    IDE_PROVIDER,
    canonical_build_provider,
    canonical_package_schema,
    validate_publication_profile,
    validate_signal_table_run,
)

from dataclasses import dataclass
import json
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping

from .contract import ScenarioError

DEPLOY_BINDING_SCHEMA = "simplwin.scenario-deploy-binding/v1"

TRANSACTION_SCHEMA = "simplwin.deploy-transaction/v1"
_LEGACY_WRAPPER_SCHEMAS = {
    "simplwin.vendor-build-deploy-transaction/v1": "simplwin.ide-build-deploy-transaction/v1",
    "simplwin.vendor-build-deploy-transaction/v2": "simplwin.ide-build-deploy-transaction/v2",
}
WRAPPER_SCHEMAS = (
    "simplwin.build-deploy-transaction/v1",
    *_LEGACY_WRAPPER_SCHEMAS.values(),
)

ADMITTED_PROVIDERS = ("cleanroom-native", IDE_PROVIDER)

NATIVE_RESULT_SCHEMA = "simpl-compiler.project-result/v1"
BUILD_RESULT_PROVIDERS = {
    NATIVE_RESULT_SCHEMA: "cleanroom-native",
    **dict.fromkeys(IDE_PACKAGE_SCHEMAS, IDE_PROVIDER),
}

#: Compare against the same processor report that supplied the deployment's running identity.
IDENTITY_COMMAND = "progcomments"
COMPILE_IDENTITY_FIELD = "Compiled On"

MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_BUILD_RESULT_BYTES = 32 * 1024 * 1024
MAX_COMPILE_IDENTITY_CHARS = 128

_HEX64 = "0123456789abcdef"


def _refuse(code: str, message: str) -> ScenarioError:
    return ScenarioError(code, message)


def _digest(value: Any, where: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _HEX64 for character in value)
    ):
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED", f"{where} is not a sha-256 digest"
        )
    return value


def _text(value: Any, where: str, *, maximum: int = 255) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED", f"{where} is not a bounded string"
        )
    return value


def _integer(value: Any, where: str, *, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED",
            f"{where} is not an integer within {low}..{high}",
        )
    return value


def _section(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _refuse("SCN-DEPLOY-RECORD-MALFORMED", f"{where} is not an object")
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


@dataclass(frozen=True)
class DeployBinding:
    record_path: Path
    record_sha256: str
    record_schema: str
    transaction_id: str
    attestation_sha256: str

    target_id: str
    target_profile: str
    classification: str
    host: str
    port: int
    slot: int
    target_identity_sha256: str
    policy_sha256: str

    project_id: str
    project_sha256: str
    lock_sha256: str
    build_result_sha256: str
    build_result_schema: str

    package_name: str
    package_sha256: str
    package_bytes: int
    provider: str
    program_sha256: str

    compiled_on: str
    source_sha256: str
    #: A digest match alone cannot distinguish two locked entrypoints with identical bytes.
    entrypoint: str

    #: Vendor builds number from the emitted SIG the publication attests; native builds use source numbering.
    signal_table_name: str | None = None
    signal_table_sha256: str | None = None
    signal_table_bytes: int | None = None

    identity_command: str = IDENTITY_COMMAND

    @property
    def identity_fields(self) -> tuple[tuple[str, str], ...]:
        return ((COMPILE_IDENTITY_FIELD, self.compiled_on),)

    def report(self) -> dict[str, Any]:
        """Exclude host paths so moving the same deployment record does not change the probe digest."""

        return {
            "schema_version": DEPLOY_BINDING_SCHEMA,
            "record": {
                "sha256": self.record_sha256,
                "document_schema": self.record_schema,
                "transaction_id": self.transaction_id,
                "attestation_sha256": self.attestation_sha256,
                "state": "committed",
            },
            "target": {
                "target_id": self.target_id,
                "target_profile": self.target_profile,
                "classification": self.classification,
                "host": self.host,
                "port": self.port,
                "slot": self.slot,
                "identity_sha256": self.target_identity_sha256,
                "policy_sha256": self.policy_sha256,
            },
            "project": {
                "project_id": self.project_id,
                "project_sha256": self.project_sha256,
                "lock_sha256": self.lock_sha256,
                "build_result_sha256": self.build_result_sha256,
                "build_result_schema": self.build_result_schema,
            },
            "package": {
                "name": self.package_name,
                "sha256": self.package_sha256,
                "bytes": self.package_bytes,
                "provider": self.provider,
                "program_sha256": self.program_sha256,
                "signal_table": (
                    None
                    if self.signal_table_sha256 is None
                    else {
                        "name": self.signal_table_name,
                        "sha256": self.signal_table_sha256,
                        "bytes": self.signal_table_bytes,
                    }
                ),
            },
            "source": {
                "sha256": self.source_sha256,
                "entrypoint": self.entrypoint,
                "bound_by": "the build result the deploy record pins by digest",
            },
            "running_program": {
                "identity_command": self.identity_command,
                "field": COMPILE_IDENTITY_FIELD,
                "compiled_on": self.compiled_on,
                "verified_by": "the run's own pre-read program identity check",
            },
        }


def load_deploy_binding(
    record_path: str | Path,
    *,
    lock_path: str | Path,
    target_policy_path: str | Path,
    build_result_path: str | Path,
    source_sha256: str,
) -> DeployBinding:
    """Recompute the source-to-slot chain before authorizing signal access."""

    record_file, raw = _read_record(record_path)
    document, wrapper = _admissible_transaction(raw, record_file)
    lock = _load_lock(lock_path)
    policy = _load_policy(target_policy_path)

    target = _section(document.get("target"), "record target")
    project = _section(document.get("project"), "record project")
    artifact = _section(document.get("artifact"), "record artifact")
    deployment = _section(document.get("deployment"), "record deployment")
    rollback_artifact = _section(
        document.get("rollback_artifact"), "record rollback_artifact"
    )

    slot = _integer(target.get("slot"), "record target slot", low=1, high=10)
    host = _text(target.get("host"), "record target host")
    port = _integer(target.get("port"), "record target port", low=1, high=65535)
    expected_identity = _digest(
        target.get("expected_identity_sha256"), "record expected target identity"
    )
    observed_identity = _digest(
        target.get("observed_identity_sha256"), "record observed target identity"
    )
    if expected_identity != observed_identity:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
            "the deploy record expected one processor identity and observed "
            "another, so it does not name a deployment that reached the "
            "processor it intended",
        )
    policy_digest = _digest(target.get("policy_sha256"), "record policy digest")

    if policy["sha256"] != policy_digest:
        raise _refuse(
            "SCN-DEPLOY-POLICY-MISMATCH",
            "the target policy handed in is not the policy the deploy record "
            f"names ({policy['sha256'][:12]}... against {policy_digest[:12]}...)",
        )
    if policy["sha256"] not in lock["asset_digests"]:
        raise _refuse(
            "SCN-DEPLOY-POLICY-MISMATCH",
            "the target policy is not an immutable asset of the project lock the "
            "deploy record names",
        )
    # Two agreeing fields inside the record cannot establish which processor the policy authorizes.
    if (
        policy["identity_sha256"] != expected_identity
        or policy["identity_sha256"] != observed_identity
    ):
        raise _refuse(
            "SCN-DEPLOY-POLICY-MISMATCH",
            "the processor identity the target policy pins is not the identity "
            "the deploy record expected and observed "
            f"({policy['identity_sha256'][:12]}... against "
            f"{expected_identity[:12]}...), so this record does not describe a "
            "deployment to the processor this policy authorizes",
        )
    if (
        policy["target_id"] != target.get("target_id")
        or policy["target_profile"] != target.get("target_profile")
        or policy["classification"] != target.get("classification")
        or policy["host"] != host
        or policy["port"] != port
        or slot not in policy["allowed_slots"]
    ):
        raise _refuse(
            "SCN-DEPLOY-POLICY-MISMATCH",
            "the target policy and the deploy record describe different targets",
        )

    # Take the truth-table requirement from the locked policy independently of the record.
    runtime = _section(document.get("runtime_scenario"), "record runtime_scenario")
    if policy["runtime_truth_table_required"] or runtime.get("required") is True:
        result = runtime.get("result")
        if runtime.get("required") is not True:
            raise _refuse(
                "SCN-DEPLOY-RECORD-UNCOMMITTED",
                "the target policy requires a runtime truth table and the deploy "
                "record reports that none was required, so the record and the "
                "policy it names disagree about what that deployment had to prove",
            )
        if not isinstance(result, Mapping) or result.get("passed") is not True:
            raise _refuse(
                "SCN-DEPLOY-RECORD-UNCOMMITTED",
                "a runtime truth table is required for this deployment and the "
                "record does not carry a passing one",
            )

    lock_digest = _digest(project.get("lock_sha256"), "record lock digest")
    if lock["sha256"] != lock_digest:
        raise _refuse(
            "SCN-DEPLOY-LOCK-MISMATCH",
            "the project lock handed in is not the lock the deploy record names "
            f"({lock['sha256'][:12]}... against {lock_digest[:12]}...)",
        )
    if (
        lock["project_id"] != project.get("project_id")
        or lock["project_sha256"] != project.get("project_sha256")
        or lock["target_profile"] != target.get("target_profile")
    ):
        raise _refuse(
            "SCN-DEPLOY-LOCK-MISMATCH",
            "the project lock and the deploy record disagree about the project "
            "identity or the target profile they belong to",
        )
    if _digest(
        rollback_artifact.get("sha256"), "record rollback artifact digest"
    ) not in lock["asset_digests"]:
        raise _refuse(
            "SCN-DEPLOY-LOCK-MISMATCH",
            "the deploy record's rollback artifact is not an immutable asset of "
            "the project lock in hand",
        )

    package_digest = _digest(artifact.get("sha256"), "record artifact digest")
    provider = canonical_build_provider(
        _text(artifact.get("provider"), "record artifact provider", maximum=64)
    )
    if provider not in ADMITTED_PROVIDERS:
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED",
            f"the deploy record names build provider {provider!r}, which the "
            "deploy transaction's artifact-identity gate does not admit",
        )

    # A lock can contain several entrypoints; match the one the build actually compiled.
    source_digest = _digest(source_sha256, "contract source digest")
    build_digest = _digest(
        project.get("build_result_sha256"), "record build result digest"
    )
    build = _load_build_result(build_result_path)
    if build["sha256"] != build_digest:
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MISMATCH",
            "the build result handed in is not the build document the deploy "
            f"record pins ({build['sha256'][:12]}... against "
            f"{build_digest[:12]}...)",
        )
    if _digest(
        artifact.get("build_result_sha256"), "record artifact build result digest"
    ) != build_digest:
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED",
            "the deploy record's artifact and project sections name different "
            "build documents",
        )
    if build["provider"] != provider:
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MISMATCH",
            f"the build document was produced by {build['provider']!r} and the "
            f"deploy record deployed a {provider!r} package",
        )
    if (
        build["project_id"] != project.get("project_id")
        or build["project_sha256"] != project.get("project_sha256")
        or build["lock_sha256"] != lock["sha256"]
        or build["target_profile"] != lock["target_profile"]
    ):
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MISMATCH",
            "the build document and the deploy record's project lock describe "
            "different locked projects",
        )
    package_name = _text(artifact.get("name"), "record artifact name")
    package_bytes = _integer(
        artifact.get("bytes"), "record artifact bytes", low=1, high=2**31
    )
    if (build["package_sha256"], build["package_bytes"], build["package_name"]) != (
        package_digest,
        package_bytes,
        package_name,
    ):
        raise _refuse(
            "SCN-DEPLOY-PACKAGE-UNBOUND",
            "the package the build document attests is not the package the "
            f"deploy record deployed ({build['package_name']} "
            f"{build['package_sha256'][:12]}... against {package_name} "
            f"{package_digest[:12]}...)",
        )
    entrypoint = build["entrypoint"]
    if build["source_sha256"] != source_digest:
        raise _refuse(
            "SCN-DEPLOY-SOURCE-UNBOUND",
            "the source this signal contract was derived from is not the source "
            f"the deployed package was built from: the build of {entrypoint!r} "
            f"names source digest {build['source_sha256'][:12]}... and this "
            f"contract's source is {source_digest[:12]}.... A source recompiled "
            "or edited since the deployment is exactly this refusal, and so is a "
            "different entrypoint of the same project: deploy it, then probe it",
        )
    if lock["sources"].get(entrypoint) != source_digest:
        raise _refuse(
            "SCN-DEPLOY-SOURCE-UNBOUND",
            f"the project lock does not pin entrypoint {entrypoint!r} at the "
            "digest the build document says produced this package "
            f"({lock['sources'].get(entrypoint, 'unpinned')!r:.20} against "
            f"{source_digest[:12]}...)",
        )

    compiled_on = _deployment_identity(deployment, package_digest, slot)

    return DeployBinding(
        record_path=record_file,
        record_sha256=sha256(raw).hexdigest(),
        record_schema=str(wrapper or TRANSACTION_SCHEMA),
        transaction_id=_text(
            document.get("transaction_id"), "record transaction_id", maximum=64
        ),
        attestation_sha256=_digest(
            document.get("attestation_sha256"), "record attestation"
        ),
        target_id=_text(target.get("target_id"), "record target_id"),
        target_profile=_text(target.get("target_profile"), "record target_profile"),
        classification=_text(target.get("classification"), "record classification"),
        host=host,
        port=port,
        slot=slot,
        target_identity_sha256=observed_identity,
        policy_sha256=policy_digest,
        project_id=_text(project.get("project_id"), "record project_id"),
        project_sha256=_digest(project.get("project_sha256"), "record project digest"),
        lock_sha256=lock_digest,
        build_result_sha256=build_digest,
        build_result_schema=build["schema_version"],
        package_name=package_name,
        package_sha256=package_digest,
        package_bytes=package_bytes,
        provider=provider,
        program_sha256=package_digest,
        compiled_on=compiled_on,
        source_sha256=source_digest,
        entrypoint=entrypoint,
        signal_table_name=build.get("signal_table_name"),
        signal_table_sha256=build.get("signal_table_sha256"),
        signal_table_bytes=build.get("signal_table_bytes"),
    )


def _read_record(record_path: str | Path) -> tuple[Path, bytes]:
    candidate = Path(record_path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file():
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNREADABLE",
            f"the deploy record {candidate} must be a regular non-symlink file",
        )
    if candidate.stat().st_size > MAX_RECORD_BYTES:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNREADABLE",
            f"the deploy record exceeds {MAX_RECORD_BYTES} bytes",
        )
    raw = candidate.read_bytes()
    return candidate, raw


def _admissible_transaction(
    raw: bytes, record_file: Path
) -> tuple[Mapping[str, Any], str | None]:
    """A fresh-build wrapper must commit the same transaction it embeds."""

    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
    except (UnicodeError, ValueError) as exc:
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED",
            f"the deploy record {record_file.name} is not valid UTF-8 JSON with "
            f"unique keys ({exc})",
        ) from exc
    if not isinstance(value, dict):
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED", "the deploy record is not a JSON object"
        )

    wrapper: str | None = None
    schema = value.get("schema_version")
    if isinstance(schema, str):
        schema = _LEGACY_WRAPPER_SCHEMAS.get(schema, schema)
    if schema in WRAPPER_SCHEMAS:
        wrapper = str(schema)
        _verify_attestation(value, "the fresh-build record")
        _committed(value, "the fresh-build record")
        build = _section(value.get("build"), "record build")
        if build.get("success") is not True or build.get("performed") is not True:
            raise _refuse(
                "SCN-DEPLOY-RECORD-UNCOMMITTED",
                "the fresh-build record does not report a successful build",
            )
        if value.get("target_contact_attempted") is not True:
            raise _refuse(
                "SCN-DEPLOY-RECORD-UNCOMMITTED",
                "the fresh-build record reports that no target was contacted",
            )
        document = value.get("deploy")
        if not isinstance(document, Mapping):
            raise _refuse(
                "SCN-DEPLOY-RECORD-UNCOMMITTED",
                "the fresh-build record carries no deploy transaction",
            )
        _reconcile_wrapper(build, document)
        value = dict(document)
        schema = value.get("schema_version")
    if schema != TRANSACTION_SCHEMA:
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED",
            "a probe binds one "
            f"{TRANSACTION_SCHEMA} document, or one fresh-build record around "
            f"it; got schema_version {schema!r}. A build result is not a "
            "deployment",
        )
    _verify_attestation(value, "the deploy transaction")
    _committed(value, "the deploy transaction")
    rollback = _section(value.get("rollback"), "record rollback")
    if rollback.get("attempted") is not False:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
            "the deploy record attempted a rollback, so the package it deployed "
            "is not what is running",
        )
    return value, wrapper


def _reconcile_wrapper(build: Mapping[str, Any], deploy: Mapping[str, Any]) -> None:
    """Bind the wrapper's claim of a fresh build to the bytes actually deployed."""

    deploy_artifact = _section(deploy.get("artifact"), "wrapped deploy artifact")
    deploy_project = _section(deploy.get("project"), "wrapped deploy project")
    build_artifact = _section(build.get("artifact"), "fresh-build artifact")
    build_project = _section(build.get("project"), "fresh-build project")
    if (
        build_artifact.get("name") != deploy_artifact.get("name")
        or build_artifact.get("sha256") != deploy_artifact.get("sha256")
        or build_artifact.get("bytes") != deploy_artifact.get("bytes")
    ):
        raise _refuse(
            "SCN-DEPLOY-WRAPPER-MISMATCH",
            "the fresh-build record's own build produced a different package "
            "than the deploy transaction it carries deployed, so its "
            "\"this invocation built what it deployed\" claim does not cover "
            "that deployment",
        )
    if build.get("build_result_sha256") != deploy_project.get("build_result_sha256"):
        raise _refuse(
            "SCN-DEPLOY-WRAPPER-MISMATCH",
            "the fresh-build record's build document is not the build document "
            "the deploy transaction it carries pinned",
        )
    if any(
        build_project.get(key) != deploy_project.get(key)
        for key in ("project_id", "project_sha256", "lock_sha256")
    ):
        raise _refuse(
            "SCN-DEPLOY-WRAPPER-MISMATCH",
            "the fresh-build record built one locked project and the deploy "
            "transaction it carries deployed another",
        )


def _verify_attestation(document: Mapping[str, Any], where: str) -> None:
    try:
        from simplwin_assets import canonical_json
    except ImportError as exc:  # pragma: no cover - packaging failure
        raise _refuse(
            "SCN-DEPLOY-DEPENDENCY",
            f"canonical JSON is unavailable, so a deploy record cannot be "
            f"content-validated: {exc}",
        ) from exc

    declared = document.get("attestation_sha256")
    body = {key: value for key, value in document.items() if key != "attestation_sha256"}
    try:
        recomputed = sha256(canonical_json(body)).hexdigest()
    except (TypeError, ValueError) as exc:
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED",
            f"{where} does not canonicalize, so its attestation cannot be "
            f"recomputed: {exc}",
        ) from exc
    if _digest(declared, f"{where} attestation") != recomputed:
        raise _refuse(
            "SCN-DEPLOY-RECORD-TAMPERED",
            f"{where}'s attestation digest is not the digest of its own bytes "
            f"({str(declared)[:12]}... against {recomputed[:12]}...), so it has "
            "been edited since it was written",
        )


def _committed(document: Mapping[str, Any], where: str) -> None:
    if document.get("state") != "committed" or document.get("success") is not True:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
            f"{where} is state {document.get('state')!r} with success "
            f"{document.get('success')!r}; only a committed, successful "
            "deployment says a package is running on the slot",
        )
    if document.get("fail_stage") is not None or document.get("fail_reason") is not None:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
            f"{where} claims a committed deployment and also names a failure",
        )


def _deployment_identity(
    deployment: Mapping[str, Any], package_sha256: str, slot: int
) -> str:
    """Every transfer digest must identify the same package as the verified running program."""

    if deployment.get("success") is not True:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
            "the deploy record's own transfer did not succeed",
        )
    if deployment.get("host_key_verified") is not True:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
            "the deploy record's session did not verify a pinned host key",
        )
    if deployment.get("fail_stage") is not None:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
            "the deploy record's transfer names a failure stage",
        )
    if _integer(deployment.get("slot"), "record deployment slot", low=1, high=10) != slot:
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED",
            "the deploy record's transfer and its target name different slots",
        )
    for key in ("local_sha256", "staged_sha256", "program_sha256"):
        if _digest(deployment.get(key), f"record deployment {key}") != package_sha256:
            raise _refuse(
                "SCN-DEPLOY-RECORD-MALFORMED",
                f"the deploy record's {key} is not the digest of the artifact it "
                "deployed, so its transfer ledger does not describe that package",
            )
    local = _compile_identity(deployment.get("compiled_on_local"), "compiled_on_local")
    remote = _compile_identity(deployment.get("compiled_on_remote"), "compiled_on_remote")
    if local != remote:
        raise _refuse(
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
            "the deploy record's local and running compile identities disagree, "
            "so it never established what the slot was running",
        )
    return remote


def _compile_identity(value: Any, where: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > MAX_COMPILE_IDENTITY_CHARS
        or any(character in value for character in "\r\n\x00")
    ):
        raise _refuse(
            "SCN-DEPLOY-RECORD-MALFORMED",
            f"record deployment {where} is not a bounded single-line running "
            "program identity",
        )
    return value.strip()


def _load_lock(lock_path: str | Path) -> dict[str, Any]:
    try:
        from simplwin_project import ProjectLock
    except ImportError as exc:  # pragma: no cover - packaging failure
        raise _refuse(
            "SCN-DEPLOY-DEPENDENCY",
            f"simplwin_project is unavailable, so a project lock cannot be "
            f"recomputed: {exc}",
        ) from exc
    try:
        lock = ProjectLock.load(lock_path)
    except Exception as exc:  # noqa: BLE001 - any lock failure is one refusal
        raise _refuse(
            "SCN-DEPLOY-LOCK-MISMATCH",
            f"the project lock could not be loaded and recomputed: {exc}",
        ) from exc
    if not lock.source_digests:
        raise _refuse(
            "SCN-DEPLOY-SOURCE-UNBOUND",
            "the project lock pins no entrypoint source digests, so nothing in it "
            "can bind this contract's source to what was deployed",
        )
    return {
        "sha256": lock.sha256,
        "project_id": lock.project_id,
        "project_sha256": lock.project_sha256,
        "target_profile": lock.target_profile,
        "sources": dict(lock.source_digests),
        "asset_digests": frozenset(asset.sha256 for asset in lock.assets),
    }


def _load_policy(target_policy_path: str | Path) -> dict[str, Any]:
    try:
        from simpl_uploader.transaction import TargetPolicy
    except ImportError as exc:
        raise _refuse(
            "SCN-DEPLOY-DEPENDENCY",
            f"simpl_uploader is unavailable, so a target policy cannot be "
            f"recomputed: {exc}",
        ) from exc
    candidate = Path(target_policy_path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file():
        raise _refuse(
            "SCN-DEPLOY-POLICY-MISMATCH",
            f"the target policy {candidate} must be a regular non-symlink file",
        )
    try:
        policy = TargetPolicy.load(candidate)
    except Exception as exc:  # noqa: BLE001 - any policy failure is one refusal
        raise _refuse(
            "SCN-DEPLOY-POLICY-MISMATCH",
            f"the target policy could not be loaded: {exc}",
        )
    try:
        policy.require_route()
    except ValueError as exc:
        raise _refuse("SCN-DEPLOY-ROUTE-MISMATCH", str(exc)) from exc
    return {
        "sha256": sha256(candidate.read_bytes()).hexdigest(),
        "target_id": policy.target_id,
        "target_profile": policy.target_profile,
        "classification": policy.classification,
        "host": policy.host,
        "port": policy.port,
        "allowed_slots": tuple(policy.allowed_slots),
        "identity_sha256": policy.identity_sha256,
        "runtime_truth_table_required": bool(policy.runtime_truth_table_required),
    }


def _load_build_result(build_result_path: str | Path) -> dict[str, Any]:
    candidate = Path(build_result_path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file():
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-UNREADABLE",
            f"the build result {candidate} must be a regular non-symlink file",
        )
    if candidate.stat().st_size > MAX_BUILD_RESULT_BYTES:
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-UNREADABLE",
            f"the build result exceeds {MAX_BUILD_RESULT_BYTES} bytes",
        )
    raw = candidate.read_bytes()
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
    except (UnicodeError, ValueError) as exc:
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MALFORMED",
            f"the build result {candidate.name} is not valid UTF-8 JSON with "
            f"unique keys ({exc})",
        ) from exc
    if not isinstance(value, dict):
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MALFORMED",
            "the build result is not a JSON object",
        )
    try:
        return build_result_identity(value, sha256(raw).hexdigest())
    except ScenarioError as exc:
        if exc.code != "SCN-DEPLOY-RECORD-MALFORMED":
            raise
        raise _refuse("SCN-DEPLOY-BUILD-RESULT-MALFORMED", exc.message) from exc


def build_result_identity(
    value: Mapping[str, Any], digest: str
) -> dict[str, Any]:
    """Normalize the compiled entrypoint and artifact identity across native and vendor build document shapes."""

    schema = canonical_package_schema(value.get("schema_version"))
    if not isinstance(schema, str) or schema not in BUILD_RESULT_PROVIDERS:
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MALFORMED",
            "a probe binds the build document its deploy record pins, which is "
            f"one of {', '.join(sorted(BUILD_RESULT_PROVIDERS))}; got "
            f"schema_version {schema!r}",
        )
    if value.get("success") is not True or canonical_build_provider(value.get("provider")) != (
        BUILD_RESULT_PROVIDERS[schema]
    ):
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MALFORMED",
            "the build result does not report a successful build by the provider "
            "its own schema names",
        )
    return _build_result_identity(value, schema, digest)


def _build_result_identity(
    value: Mapping[str, Any], schema: str, digest: str
) -> dict[str, Any]:
    project = _section(value.get("project"), "build result project")
    common = {
        "schema_version": schema,
        "sha256": digest,
        "provider": BUILD_RESULT_PROVIDERS[schema],
        "project_id": _text(project.get("project_id"), "build result project_id"),
        "project_sha256": _digest(
            project.get("project_sha256"), "build result project digest"
        ),
        "lock_sha256": _digest(project.get("lock_sha256"), "build result lock digest"),
        "target_profile": _text(
            project.get("target_profile"), "build result target_profile"
        ),
        "entrypoint": _text(project.get("entrypoint"), "build result entrypoint"),
        "source_sha256": _digest(
            project.get("source_sha256"), "build result source digest"
        ),
    }
    if schema == NATIVE_RESULT_SCHEMA:
        artifacts = value.get("artifacts")
        if not isinstance(artifacts, list):
            raise _refuse(
                "SCN-DEPLOY-BUILD-RESULT-MALFORMED",
                "the locked native build result declares no artifact list",
            )
        packages = [
            item
            for item in artifacts
            if isinstance(item, Mapping)
            and isinstance(item.get("name"), str)
            and item["name"].casefold().endswith(".lpz")
        ]
        if len(packages) != 1:
            raise _refuse(
                "SCN-DEPLOY-BUILD-RESULT-MALFORMED",
                f"the locked native build result declares {len(packages)} LPZ "
                "artifacts; exactly one is the package that was deployed",
            )
        package = packages[0]
        return {
            **common,
            "package_name": _text(package.get("name"), "build result artifact name"),
            "package_sha256": _digest(
                package.get("sha256"), "build result artifact digest"
            ),
            "package_bytes": _integer(
                package.get("bytes"), "build result artifact bytes", low=1, high=2**31
            ),
        }
    package = _section(value.get("package"), "vendor package attestation package")
    if schema == IDE_PACKAGE_SCHEMA:
        try:
            validate_publication_profile(value)
            validate_signal_table_run(value)
        except ValueError as exc:
            raise _refuse("SCN-DEPLOY-BUILD-RESULT-MALFORMED", str(exc)) from exc
    stem = _text(package.get("stem"), "vendor package stem")
    return {
        **common,
        "package_name": f"{stem}.lpz",
        "package_sha256": _digest(package.get("sha256"), "vendor package digest"),
        "package_bytes": _integer(
            package.get("bytes"), "vendor package bytes", low=1, high=2**31
        ),
        **_vendor_signal_table_identity(
            value.get("signal_table"), stem,
            require_agreement=schema != IDE_PACKAGE_SCHEMA,
        ),
    }


def _vendor_signal_table_identity(
    table: Any, stem: str, *, require_agreement: bool = True,
) -> dict[str, Any]:
    if table is None:
        return {
            "signal_table_name": None,
            "signal_table_sha256": None,
            "signal_table_bytes": None,
        }
    section = _section(table, "vendor package signal_table")
    name = _text(section.get("name"), "vendor package signal table name")
    if name != f"{stem}.sig":
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MALFORMED",
            f"the vendor package attests a signal table named {name!r}, which "
            f"is not the package's own sidecar name {stem + '.sig'!r}",
        )
    if require_agreement and section.get("agreed_across_runs") is not True:
        raise _refuse(
            "SCN-DEPLOY-BUILD-RESULT-MALFORMED",
            "the vendor package's signal table is not stated as the table "
            "both isolated runs emitted, so it attests no deterministic "
            "numbering",
        )
    return {
        "signal_table_name": name,
        "signal_table_sha256": _digest(
            section.get("sha256"), "vendor package signal table digest"
        ),
        "signal_table_bytes": _integer(
            section.get("bytes"), "vendor package signal table bytes",
            low=1, high=2**31,
        ),
    }
