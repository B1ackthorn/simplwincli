from __future__ import annotations

import re
from typing import Any, Mapping

IDE_PROVIDER = "ide"
LEGACY_IDE_PROVIDER = "vendor-local"
IDE_PACKAGE_V1_SCHEMA = "simpl-compiler.ide-package/v1"
IDE_PACKAGE_SCHEMA = "simpl-compiler.ide-package/v2"
IDE_PACKAGE_SCHEMAS = (IDE_PACKAGE_V1_SCHEMA, IDE_PACKAGE_SCHEMA)
_LEGACY_PACKAGE_SCHEMAS = {
    "simpl-compiler.vendor-local-package/v1": IDE_PACKAGE_V1_SCHEMA,
    "simpl-compiler.vendor-local-package/v2": IDE_PACKAGE_SCHEMA,
}
PUBLICATION_PROFILES = ("routine", "qualification")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def canonical_build_provider(provider: Any) -> Any:
    return IDE_PROVIDER if provider == LEGACY_IDE_PROVIDER else provider


def canonical_package_schema(schema: Any) -> Any:
    return _LEGACY_PACKAGE_SCHEMAS.get(schema, schema) if isinstance(schema, str) else schema


def publication_run_count(profile: str) -> int:
    if profile not in PUBLICATION_PROFILES:
        raise ValueError("publication profile must be routine or qualification")
    return 1 if profile == "routine" else 2


def validate_publication_profile(value: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the runs required by a truthful, supported publication receipt."""

    schema = canonical_package_schema(value.get("schema_version"))
    if schema not in IDE_PACKAGE_SCHEMAS:
        raise ValueError("unsupported IDE publication schema")
    legacy = schema == IDE_PACKAGE_V1_SCHEMA
    profile = "qualification"
    if not legacy:
        validation = value.get("validation")
        if not isinstance(validation, Mapping) or set(validation) != {"profile", "run_count"}:
            raise ValueError("publication has no exact validation profile")
        profile = validation["profile"]
        count = publication_run_count(profile)
        if type(validation["run_count"]) is not int or validation["run_count"] != count:
            raise ValueError("publication run count disagrees with its profile")
    labels = ("attested",) if profile == "routine" else ("attested", "corroborating")
    runs = value.get("runs")
    if not isinstance(runs, Mapping) or set(runs) != set(labels) or any(
        not isinstance(runs[label], str) or not _DIGEST.fullmatch(runs[label])
        for label in labels
    ):
        raise ValueError("publication run identities disagree with its profile")
    determinism = value.get("determinism")
    if not isinstance(determinism, Mapping) or determinism.get("diagnostics") != []:
        raise ValueError("publication has no accepted reproducibility disposition")
    if profile == "routine":
        if determinism.get("status") != "not-run" or determinism.get("accepted") is not None:
            raise ValueError("a routine publication cannot claim measured reproducibility")
    elif determinism.get("accepted") is not True or (
        not legacy and determinism.get("status") != "passed"
    ):
        raise ValueError("qualification requires two agreeing isolated runs")
    if not legacy:
        execution = value.get("execution")
        if not isinstance(execution, Mapping) or set(execution) != {"compiler_runs", "artifact_reused", "cache_key"}:
            raise ValueError("publication has no exact execution disposition")
        reused = execution["artifact_reused"]
        key = execution["cache_key"]
        if type(reused) is not bool or type(execution["compiler_runs"]) is not int:
            raise ValueError("publication execution counts are malformed")
        if execution["compiler_runs"] != (0 if reused else len(labels)):
            raise ValueError("publication execution count disagrees with artifact reuse")
        if key is not None and (not isinstance(key, str) or not _DIGEST.fullmatch(key)):
            raise ValueError("publication cache key is malformed")
        if reused and (profile != "routine" or key is None):
            raise ValueError("only a keyed routine publication can reuse an artifact")
    return labels


def validate_signal_table_run(value: Mapping[str, Any]) -> None:
    labels = validate_publication_profile(value)
    table = value.get("signal_table")
    if not isinstance(table, Mapping) or table.get("agreed_across_runs") is not (len(labels) == 2):
        raise ValueError("signal table agreement disagrees with the publication profile")
    if canonical_package_schema(value["schema_version"]) == IDE_PACKAGE_SCHEMA and (
        table.get("source_run") != value["runs"]["attested"]
    ):
        raise ValueError("signal table is not bound to the attested run")
