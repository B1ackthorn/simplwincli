from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import Any

import pytest

from simplwin_assets import canonical_json

from simplwin_scenario.contract import ScenarioError
from simplwin_scenario.deploy_binding import (
    DEPLOY_BINDING_SCHEMA,
    load_deploy_binding,
)
from simplwin_scenario.tests import _deploy


def _load(bench, *, source_sha256: str = _deploy.SOURCE_SHA256, **overrides):
    return load_deploy_binding(
        overrides.get("record", bench["record"]),
        lock_path=overrides.get("lock", bench["lock"]),
        target_policy_path=overrides.get("policy", bench["policy"]),
        build_result_path=overrides.get("build_result", bench["build_result"]),
        source_sha256=source_sha256,
    )


def _reseal(document: dict[str, Any]) -> None:
    body = {key: value for key, value in document.items() if key != "attestation_sha256"}
    document["attestation_sha256"] = sha256(canonical_json(body)).hexdigest()


def test_a_real_committed_deploy_record_binds_target_slot_package_and_identity(tmp_path):
    bench = _deploy.deployment(tmp_path)
    binding = _load(bench)
    report = binding.report()

    assert report["schema_version"] == DEPLOY_BINDING_SCHEMA
    assert report["record"]["document_schema"] == "simplwin.deploy-transaction/v1"
    assert report["record"]["state"] == "committed"
    assert report["target"]["host"] == _deploy.HOST
    assert report["target"]["port"] == _deploy.PORT
    assert report["target"]["slot"] == _deploy.SLOT
    assert report["target"]["identity_sha256"] == _deploy.IDENTITY_SHA256
    assert report["package"]["sha256"] == bench["package_sha256"]
    assert report["package"]["program_sha256"] == bench["package_sha256"]
    assert report["project"]["lock_sha256"] == bench["lock_sha256"]
    assert report["running_program"]["compiled_on"] == _deploy.RUNNING_COMPILED_ON
    assert report["source"]["entrypoint"] == _deploy.SOURCE_PATH
    assert report["source"]["sha256"] == _deploy.SOURCE_SHA256
    assert report["project"]["build_result_schema"] == "simpl-compiler.project-result/v1"
    assert report["project"]["build_result_sha256"] == sha256(
        Path(bench["build_result"]).read_bytes()
    ).hexdigest()
    assert binding.identity_fields == (
        ("Compiled On", _deploy.RUNNING_COMPILED_ON),
    )
    assert report["record"]["attestation_sha256"] == bench["document"]["attestation_sha256"]
    assert report["record"]["sha256"] == sha256(
        Path(bench["record"]).read_bytes()
    ).hexdigest()
    assert "path" not in report["record"]
    assert binding.record_path == Path(bench["record"]).absolute()


def test_a_fresh_build_record_is_admitted_through_the_transaction_it_embeds(tmp_path):
    bench = _deploy.deployment(tmp_path)
    wrapper = {
        "schema_version": "simplwin.build-deploy-transaction/v1",
        "run_id": "f" * 32,
        "actor_id": "agent/t5g",
        "provider": "cleanroom-native",
        "caller_supplied_artifact": False,
        "started_utc": "2026-08-18T00:00:00Z",
        "build": {
            "performed": True,
            "success": True,
            "provider": "cleanroom-native",
            "artifact": dict(bench["document"]["artifact"]),
            "build_result_sha256": bench["document"]["project"]["build_result_sha256"],
            "project": {
                key: bench["document"]["project"][key]
                for key in ("project_id", "project_sha256", "lock_sha256")
            },
        },
        "deploy": bench["document"],
        "target_contact_attempted": True,
        "success": True,
        "state": "committed",
        "fail_stage": None,
        "fail_reason": None,
        "finished_utc": "2026-08-18T00:01:00Z",
    }
    _reseal(wrapper)
    path = Path(bench["root"]) / "build-deploy.json"
    path.write_text(json.dumps(wrapper, indent=2, sort_keys=True), encoding="utf-8")

    binding = _load(bench, record=path)
    assert binding.record_schema == "simplwin.build-deploy-transaction/v1"
    assert binding.compiled_on == _deploy.RUNNING_COMPILED_ON


def _wrapper(bench, *, schema="simplwin.build-deploy-transaction/v1", **build_overrides) -> Path:
    build = {
        "performed": True,
        "success": True,
        "provider": bench["document"]["artifact"]["provider"],
        "artifact": dict(bench["document"]["artifact"]),
        "build_result_sha256": bench["document"]["project"]["build_result_sha256"],
        "project": {
            key: bench["document"]["project"][key]
            for key in ("project_id", "project_sha256", "lock_sha256")
        },
    }
    build.update(build_overrides)
    wrapper = {
        "schema_version": schema,
        "run_id": "f" * 32,
        "actor_id": "agent/t5g",
        "provider": bench["document"]["artifact"]["provider"],
        "caller_supplied_artifact": False,
        "started_utc": "2026-08-18T00:00:00Z",
        "build": build,
        "deploy": bench["document"],
        "target_contact_attempted": True,
        "success": True,
        "state": "committed",
        "fail_stage": None,
        "fail_reason": None,
        "finished_utc": "2026-08-18T00:01:00Z",
    }
    _reseal(wrapper)
    path = Path(bench["root"]) / "build-deploy.json"
    path.write_text(json.dumps(wrapper, indent=2, sort_keys=True), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "override",
    [
        {"artifact": {"name": "other.lpz", "sha256": "7" * 64, "bytes": 4096}},
        {"build_result_sha256": "8" * 64},
        {
            "project": {
                "project_id": "example/audit/unrelated",
                "project_sha256": "9" * 64,
                "lock_sha256": "a" * 64,
            }
        },
    ],
)
def test_a_wrapper_that_did_not_build_what_it_carries_is_refused(tmp_path, override):
    bench = _deploy.deployment(tmp_path)
    with pytest.raises(ScenarioError) as raised:
        _load(bench, record=_wrapper(bench, **override))
    assert raised.value.code == "SCN-DEPLOY-WRAPPER-MISMATCH"


def test_another_locked_entrypoint_of_the_same_project_is_refused(tmp_path):
    other_source = "b" * 64
    bench = _deploy.deployment(
        tmp_path,
        sources={_deploy.SOURCE_PATH: _deploy.SOURCE_SHA256, "unrelated-panel.smw": other_source},
        build_entrypoint=_deploy.SOURCE_PATH,
    )
    assert _load(bench).entrypoint == _deploy.SOURCE_PATH
    with pytest.raises(ScenarioError) as raised:
        _load(bench, source_sha256=other_source)
    assert raised.value.code == "SCN-DEPLOY-SOURCE-UNBOUND"
    assert "different entrypoint" in raised.value.message


def test_a_build_document_the_record_does_not_pin_is_refused(tmp_path):
    bench = _deploy.deployment(tmp_path)
    other = _deploy.deployment(
        tmp_path / "second", source_path="other.smw", source_sha256="d" * 64
    )
    with pytest.raises(ScenarioError) as raised:
        _load(bench, build_result=other["build_result"])
    assert raised.value.code == "SCN-DEPLOY-BUILD-RESULT-MISMATCH"


def test_a_build_document_whose_package_is_not_the_deployed_one_is_refused(tmp_path):
    bench = _deploy.deployment(tmp_path)
    build = json.loads(Path(bench["build_result"]).read_bytes())
    build["artifacts"] = [
        {"name": build["artifacts"][0]["name"], "sha256": "c" * 64, "bytes": 321}
    ]
    Path(bench["build_result"]).write_text(
        json.dumps(build, sort_keys=True), encoding="utf-8"
    )

    def _mutate(document: dict[str, Any]) -> None:
        digest = sha256(Path(bench["build_result"]).read_bytes()).hexdigest()
        document["project"] = {**document["project"], "build_result_sha256": digest}
        document["artifact"] = {**document["artifact"], "build_result_sha256": digest}
        _reseal(document)

    document = dict(bench["document"])
    _mutate(document)
    Path(bench["record"]).write_text(
        json.dumps(document, indent=2, sort_keys=True), encoding="utf-8"
    )
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == "SCN-DEPLOY-PACKAGE-UNBOUND"


def test_a_build_document_without_an_entrypoint_binds_nothing(tmp_path):
    bench = _deploy.deployment(tmp_path)
    build = json.loads(Path(bench["build_result"]).read_bytes())
    build["project"].pop("entrypoint")
    Path(bench["build_result"]).write_text(
        json.dumps(build, sort_keys=True), encoding="utf-8"
    )
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == "SCN-DEPLOY-BUILD-RESULT-MALFORMED"


def test_an_attested_ide_package_is_the_other_admissible_build_document(
    tmp_path,
):
    from simplwin_scenario.deploy_binding import _load_build_result

    attestation = {
        "schema_version": "simpl-compiler.ide-package/v1",
        "success": True,
        "provider": "ide",
        "project": {
            "project_id": _deploy.PROJECT_ID,
            "project_sha256": "b" * 64,
            "lock_sha256": "c" * 64,
            "target_profile": _deploy.TARGET_PROFILE,
            "entrypoint": _deploy.SOURCE_PATH,
            "source_sha256": _deploy.SOURCE_SHA256,
        },
        "package": {
            "schema_version": "simpl-compiler.hybrid-package/v1",
            "stem": "program",
            "sha256": "e" * 64,
            "bytes": 8192,
        },
    }
    path = tmp_path / "ide-package.json"
    path.write_text(json.dumps(attestation, sort_keys=True), encoding="utf-8")
    loaded = _load_build_result(path)
    assert loaded["provider"] == "ide"
    assert loaded["entrypoint"] == _deploy.SOURCE_PATH
    assert loaded["source_sha256"] == _deploy.SOURCE_SHA256
    assert loaded["package_name"] == "program.lpz"
    assert loaded["package_sha256"] == "e" * 64
    assert loaded["sha256"] == sha256(path.read_bytes()).hexdigest()

    attestation["provider"] = "cleanroom-native"
    path.write_text(json.dumps(attestation, sort_keys=True), encoding="utf-8")
    with pytest.raises(ScenarioError) as raised:
        _load_build_result(path)
    assert raised.value.code == "SCN-DEPLOY-BUILD-RESULT-MALFORMED"


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize("provider", ["vendor-local", "ide"])
def test_ide_deploy_records_bind_the_original_build_and_wrapper_bytes(tmp_path, version, provider):
    bench = _deploy.deployment(tmp_path)
    build = json.loads(bench["build_result"].read_bytes())
    package = build.pop("artifacts")[0]
    build.update(
        schema_version=f"simpl-compiler.{provider}-package/v{version}",
        provider=provider,
        package={"stem": Path(package["name"]).stem, "sha256": package["sha256"], "bytes": package["bytes"]},
    )
    if version == 2:
        run = "e" * 64
        build.update(
            validation={"profile": "routine", "run_count": 1},
            runs={"attested": run},
            determinism={"status": "not-run", "accepted": None, "diagnostics": []},
            execution={"compiler_runs": 1, "artifact_reused": False, "cache_key": None},
            signal_table={
                "name": f"{Path(package['name']).stem}.sig", "bytes": 1, "sha256": "f" * 64,
                "agreed_across_runs": False, "source_run": run,
            },
        )
    raw_build = canonical_json(build)
    bench["build_result"].write_bytes(raw_build)
    digest = sha256(raw_build).hexdigest()
    document = bench["document"]
    document["artifact"].update(provider=provider, build_result_sha256=digest)
    document["project"]["build_result_sha256"] = digest
    _reseal(document)
    bench["record"].write_bytes(canonical_json(document))

    wrapper_provider = "vendor" if provider == "vendor-local" else "ide"
    wrapper = _wrapper(bench, schema=f"simplwin.{wrapper_provider}-build-deploy-transaction/v{version}")
    binding = _load(bench, record=wrapper)
    assert binding.provider == _load(bench).provider == "ide"
    assert binding.record_schema == f"simplwin.ide-build-deploy-transaction/v{version}"
    assert binding.build_result_schema == f"simpl-compiler.ide-package/v{version}"
    assert binding.build_result_sha256 == digest
    assert binding.record_sha256 == sha256(wrapper.read_bytes()).hexdigest()
    assert binding.lock_sha256 == bench["lock_sha256"]


def test_a_deploy_record_is_not_a_build_document(tmp_path):
    bench = _deploy.deployment(tmp_path)
    with pytest.raises(ScenarioError) as raised:
        _load(bench, build_result=bench["record"])
    assert raised.value.code == "SCN-DEPLOY-BUILD-RESULT-MALFORMED"


def test_a_policy_that_pins_another_processor_is_refused(tmp_path):
    def _mutate(document: dict[str, Any]) -> None:
        document["target"] = {
            **document["target"],
            "expected_identity_sha256": "9" * 64,
            "observed_identity_sha256": "9" * 64,
        }
        _reseal(document)

    bench = _deploy.deployment(tmp_path, mutate=_mutate)
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == "SCN-DEPLOY-POLICY-MISMATCH"
    assert "processor identity" in raised.value.message


def test_a_policy_that_requires_a_truth_table_is_not_satisfied_by_a_record_saying_it_did_not(
    tmp_path,
):
    bench = _deploy.deployment(tmp_path, runtime_truth_table_required=False)
    policy = json.loads(Path(bench["policy"]).read_bytes())
    policy["runtime_truth_table_required"] = True
    Path(bench["policy"]).write_text(json.dumps(policy, sort_keys=True), encoding="utf-8")
    document = dict(bench["document"])
    document["target"] = {
        **document["target"],
        "policy_sha256": sha256(Path(bench["policy"]).read_bytes()).hexdigest(),
    }
    _reseal(document)
    Path(bench["record"]).write_text(
        json.dumps(document, indent=2, sort_keys=True), encoding="utf-8"
    )
    lock = json.loads(Path(bench["lock"]).read_bytes())
    lock["assets"] = [
        {**asset, "sha256": document["target"]["policy_sha256"]}
        if asset["asset_id"] == "fixture/target-policy"
        else asset
        for asset in lock["assets"]
    ]
    Path(bench["lock"]).write_text(json.dumps(lock, sort_keys=True), encoding="utf-8")
    document["project"] = {
        **document["project"],
        "lock_sha256": __import__("simplwin_project").ProjectLock.load(
            bench["lock"]
        ).sha256,
    }
    _reseal(document)
    Path(bench["record"]).write_text(
        json.dumps(document, indent=2, sort_keys=True), encoding="utf-8"
    )
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == "SCN-DEPLOY-RECORD-UNCOMMITTED"
    assert "runtime truth table" in raised.value.message


def test_a_source_the_deployed_lock_does_not_pin_is_refused(tmp_path):
    bench = _deploy.deployment(tmp_path)
    with pytest.raises(ScenarioError) as raised:
        _load(bench, source_sha256="c" * 64)
    assert raised.value.code == "SCN-DEPLOY-SOURCE-UNBOUND"
    assert "recompiled" in raised.value.message


def test_a_lock_that_pins_no_sources_cannot_bind_anything(tmp_path):
    bench = _deploy.deployment(tmp_path)
    document = json.loads(Path(bench["lock"]).read_bytes())
    document["sources"] = {}
    Path(bench["lock"]).write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == "SCN-DEPLOY-SOURCE-UNBOUND"


def test_an_edited_record_is_refused_by_its_own_recomputed_attestation(tmp_path):
    bench = _deploy.deployment(tmp_path)
    document = dict(bench["document"])
    document["target"] = {**document["target"], "slot": 3}
    Path(bench["record"]).write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == "SCN-DEPLOY-RECORD-TAMPERED"


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (lambda d: d.update(state="rolled_back"), "SCN-DEPLOY-RECORD-UNCOMMITTED"),
        (lambda d: d.update(success=False), "SCN-DEPLOY-RECORD-UNCOMMITTED"),
        (
            lambda d: d.update(fail_stage="verify", fail_reason="mismatch"),
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
        ),
        (
            lambda d: d.update(rollback={"attempted": True, "success": True}),
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
        ),
        (
            lambda d: d.update(
                runtime_scenario={**d["runtime_scenario"], "required": True}
            ),
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
        ),
        (
            lambda d: d.update(deployment={**d["deployment"], "success": False}),
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
        ),
        (
            lambda d: d.update(
                deployment={**d["deployment"], "host_key_verified": False}
            ),
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
        ),
        (
            lambda d: d.update(
                deployment={**d["deployment"], "compiled_on_remote": "9/9/2026 1:00 AM"}
            ),
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
        ),
        (
            lambda d: d.update(
                deployment={**d["deployment"], "compiled_on_remote": "", "compiled_on_local": ""}
            ),
            "SCN-DEPLOY-RECORD-MALFORMED",
        ),
        (
            lambda d: d.update(deployment={**d["deployment"], "program_sha256": "d" * 64}),
            "SCN-DEPLOY-RECORD-MALFORMED",
        ),
        (
            lambda d: d.update(deployment={**d["deployment"], "slot": 3}),
            "SCN-DEPLOY-RECORD-MALFORMED",
        ),
        (
            lambda d: d.update(artifact={**d["artifact"], "provider": "vendor-cloud"}),
            "SCN-DEPLOY-RECORD-MALFORMED",
        ),
        (
            lambda d: d.update(
                target={**d["target"], "observed_identity_sha256": "e" * 64}
            ),
            "SCN-DEPLOY-RECORD-UNCOMMITTED",
        ),
        (
            lambda d: d.update(rollback_artifact={**d["rollback_artifact"], "sha256": "f" * 64}),
            "SCN-DEPLOY-LOCK-MISMATCH",
        ),
        (
            lambda d: d.update(project={**d["project"], "project_id": "example/other"}),
            "SCN-DEPLOY-LOCK-MISMATCH",
        ),
    ],
)
def test_a_resealed_record_that_says_less_than_a_deployment_is_refused(
    tmp_path, edit, code
):
    def _mutate(document: dict[str, Any]) -> None:
        edit(document)
        _reseal(document)

    bench = _deploy.deployment(tmp_path, mutate=_mutate)
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == code


def test_a_lock_the_record_does_not_name_is_refused(tmp_path):
    bench = _deploy.deployment(tmp_path)
    other = _deploy.deployment(tmp_path / "second", source_path="other.smw")
    with pytest.raises(ScenarioError) as raised:
        _load(bench, lock=other["lock"])
    assert raised.value.code == "SCN-DEPLOY-LOCK-MISMATCH"


def test_a_policy_the_record_does_not_name_is_refused(tmp_path):
    bench = _deploy.deployment(tmp_path)
    document = json.loads(Path(bench["policy"]).read_bytes())
    document["classification"] = "production"
    document["runtime_truth_table_required"] = True
    Path(bench["policy"]).write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == "SCN-DEPLOY-POLICY-MISMATCH"


def test_a_build_result_is_not_a_deployment(tmp_path):
    bench = _deploy.deployment(tmp_path)
    with pytest.raises(ScenarioError) as raised:
        _load(bench, record=Path(bench["root"]) / "compile-result.json")
    assert raised.value.code == "SCN-DEPLOY-RECORD-MALFORMED"


def test_a_missing_or_symlinked_record_is_refused(tmp_path):
    bench = _deploy.deployment(tmp_path)
    with pytest.raises(ScenarioError) as raised:
        _load(bench, record=tmp_path / "nothing.json")
    assert raised.value.code == "SCN-DEPLOY-RECORD-UNREADABLE"

    link = tmp_path / "link.json"
    link.symlink_to(bench["record"])
    with pytest.raises(ScenarioError) as raised:
        _load(bench, record=link)
    assert raised.value.code == "SCN-DEPLOY-RECORD-UNREADABLE"


def test_a_record_that_is_not_json_is_refused(tmp_path):
    bench = _deploy.deployment(tmp_path)
    Path(bench["record"]).write_bytes(b"{not json")
    with pytest.raises(ScenarioError) as raised:
        _load(bench)
    assert raised.value.code == "SCN-DEPLOY-RECORD-MALFORMED"
