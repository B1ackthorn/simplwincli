from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from release.evidence import (
    ReleaseEvidenceError,
    generate_evidence,
    parse_product_lock,
    source_identity,
    verify_evidence,
)
from release.test_verify_product_wheel import _write_wheel


REVISION = "a" * 40
JSONSCHEMA_HASH = "1" * 64
PARAMIKO_HASH = "2" * 64
LOCK = f"""# deterministic test lock
jsonschema==4.26.0 \\
    --hash=sha256:{JSONSCHEMA_HASH}
    # via -r requirements/requirements-product.in
paramiko==5.0.0 \\
    --hash=sha256:{PARAMIKO_HASH}
    # via -r requirements/requirements-product.in
""".encode()
INPUT = b"jsonschema==4.26.0\nparamiko==5.0.0\n"
METADATA = b"""Metadata-Version: 2.1
Name: simplwincli
Version: 0.1.0
License: Proprietary
Requires-Dist: jsonschema<5,>=4.26
Requires-Dist: paramiko<6,>=5
Provides-Extra: test
Requires-Dist: pytest<10,>=9; extra == "test"

"""


def _registry() -> dict[str, object]:
    return {
        "schema_version": "simplwin.capability-registry/v1",
        "profile": "product-native",
        "content_sha256": "3" * 64,
        "capabilities": [
            {
                "id": "program.parse",
                "provider": "portable",
                "product_plane": "native-product",
            }
        ],
        "surfaces": [{"id": "python-cli:program.parse", "kind": "python-cli"}],
    }


def _write(path: Path, relative: str, payload: bytes) -> None:
    target = path / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)


@pytest.fixture(autouse=True)
def _neutral_site_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SIMPLWIN_SITE_PROFILE", raising=False)


def _source(
    path: Path,
    registry: dict[str, object] | None = None,
    license_line: bytes = b'license = {text = "Proprietary"}',
) -> Path:
    registry = registry or _registry()
    _write(path, "requirements/requirements-product.in", INPUT)
    _write(path, "requirements/requirements-product.lock", LOCK)
    _write(path, "pyproject.toml", b"[project]\nname='simplwincli'\n" + license_line + b"\n")
    _write(
        path,
        "src/simplwin_controller/data/product_registry.json",
        json.dumps(registry).encode("utf-8"),
    )
    _write(
        path,
        "release/build_epoch.json",
        b'{"schema_version":"simplwin.release-build-epoch/v1",'
        b'"source_date_epoch":946684800}\n',
    )
    _write(path, "release/build_reproducible_wheel.py", b"# bounded builder\n")
    _write(path, "source.txt", b"portable source\n")
    return path


def _wheel(path: Path, registry: dict[str, object] | None = None) -> Path:
    return _write_wheel(path, registry=registry or _registry(), metadata=METADATA)


def _generate_fixture(tmp_path: Path, *, comparison: bool = True):
    source = _source(tmp_path / "source")
    wheel_dir = tmp_path / "wheel"
    wheel_dir.mkdir()
    wheel = _wheel(wheel_dir)
    comparison_wheel = None
    if comparison:
        compare_dir = tmp_path / "comparison"
        compare_dir.mkdir()
        comparison_wheel = compare_dir / wheel.name
        shutil.copyfile(wheel, comparison_wheel)
    output = tmp_path / "evidence"
    receipt = generate_evidence(
        source,
        wheel,
        output,
        source_mode="export",
        source_revision=REVISION,
        comparison_wheel=comparison_wheel,
    )
    return source, wheel, comparison_wheel, output, receipt


def test_evidence_is_deterministic_reconstructed_and_path_free(tmp_path: Path) -> None:
    source_a, wheel_a, comparison, output_a, receipt_a = _generate_fixture(tmp_path)
    source_b = tmp_path / "source-b"
    shutil.copytree(source_a, source_b)
    for path in source_b.rglob("*"):
        os.utime(path, (1_700_000_000, 1_700_000_000), follow_symlinks=os.utime not in os.supports_follow_symlinks)
    output_b = tmp_path / "evidence-b"
    receipt_b = generate_evidence(
        source_b,
        wheel_a,
        output_b,
        source_mode="export",
        source_revision=REVISION,
        comparison_wheel=comparison,
    )
    assert receipt_a == receipt_b
    assert sorted(item.name for item in output_a.iterdir()) == sorted(
        item.name for item in output_b.iterdir()
    )
    for left in output_a.iterdir():
        right = output_b / left.name
        assert left.read_bytes() == right.read_bytes()
        assert str(tmp_path).encode() not in left.read_bytes()
    result = verify_evidence(
        source_a,
        wheel_a,
        output_a / receipt_a["spdx"]["name"],
        output_a / receipt_a["provenance"]["name"],
        source_mode="export",
        source_revision=REVISION,
        comparison_wheel=comparison,
    )
    assert result["success"] is True
    assert result["claims"] == {
        "hermetic": False,
        "reproducibleTwoBuilds": True,
        "signed": False,
        "sourceRevisionVerified": False,
        "transparencyPublished": False,
        "wheelBoundaryVerified": True,
    }


def test_single_build_does_not_claim_reproducibility(tmp_path: Path) -> None:
    _source_path, _wheel_path, _comparison, _output, receipt = _generate_fixture(
        tmp_path, comparison=False
    )
    assert receipt["claims"]["reproducibleTwoBuilds"] is False


def test_cli_bytes_ignore_locale_timezone_and_hash_seed(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    wheel_dir = tmp_path / "wheel"
    comparison_dir = tmp_path / "comparison"
    wheel_dir.mkdir()
    comparison_dir.mkdir()
    wheel = _wheel(wheel_dir)
    comparison = comparison_dir / wheel.name
    shutil.copyfile(wheel, comparison)
    script = Path(__file__).resolve().parent / "generate_release_evidence.py"
    outputs = (tmp_path / "evidence-a", tmp_path / "evidence-b")
    environments = (
        {"LC_ALL": "C", "PYTHONHASHSEED": "1", "TZ": "UTC"},
        {"LC_ALL": "C", "PYTHONHASHSEED": "777", "TZ": "Pacific/Honolulu"},
    )
    for output, changed in zip(outputs, environments, strict=True):
        environment = dict(os.environ)
        environment.update(changed)
        subprocess.run(
            [
                sys.executable,
                str(script),
                str(source),
                str(wheel),
                str(output),
                "--source-mode",
                "export",
                "--source-revision",
                REVISION,
                "--comparison-wheel",
                str(comparison),
            ],
            check=True,
            capture_output=True,
            env=environment,
            text=True,
        )
    left = sorted(outputs[0].iterdir(), key=lambda path: path.name)
    right = sorted(outputs[1].iterdir(), key=lambda path: path.name)
    assert [item.name for item in left] == [item.name for item in right]
    assert all(
        a.read_bytes() == b.read_bytes() for a, b in zip(left, right, strict=True)
    )


@pytest.mark.parametrize("document", ("spdx", "provenance"))
def test_evidence_tamper_is_rejected(tmp_path: Path, document: str) -> None:
    source, wheel, comparison, output, receipt = _generate_fixture(tmp_path)
    target = output / receipt[document]["name"]
    target.write_bytes(target.read_bytes() + b" ")
    with pytest.raises(ReleaseEvidenceError, match="reconstructed truth"):
        verify_evidence(
            source,
            wheel,
            output / receipt["spdx"]["name"],
            output / receipt["provenance"]["name"],
            source_mode="export",
            source_revision=REVISION,
            comparison_wheel=comparison,
        )


def test_source_drift_after_generation_is_rejected(tmp_path: Path) -> None:
    source, wheel, comparison, output, receipt = _generate_fixture(tmp_path)
    (source / "source.txt").write_text("drift\n")
    with pytest.raises(ReleaseEvidenceError, match="reconstructed truth"):
        verify_evidence(
            source,
            wheel,
            output / receipt["spdx"]["name"],
            output / receipt["provenance"]["name"],
            source_mode="export",
            source_revision=REVISION,
            comparison_wheel=comparison,
        )


def test_registry_source_and_wheel_must_be_byte_identical(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    wheel_dir = tmp_path / "wheel"
    wheel_dir.mkdir()
    changed = _registry()
    changed["content_sha256"] = "4" * 64
    wheel = _wheel(wheel_dir, changed)
    with pytest.raises(ReleaseEvidenceError, match="registry differs"):
        generate_evidence(
            source,
            wheel,
            tmp_path / "evidence",
            source_mode="export",
            source_revision=REVISION,
        )


def test_platform_conditional_runtime_requirement_is_not_hidden(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    wheel_dir = tmp_path / "wheel"
    wheel_dir.mkdir()
    metadata = METADATA.replace(
        b"\n\n", b'\nRequires-Dist: extra-runtime; sys_platform == "win32"\n\n'
    )
    wheel = _write_wheel(wheel_dir, registry=_registry(), metadata=metadata)
    with pytest.raises(ReleaseEvidenceError, match="unconditional ranges"):
        generate_evidence(
            source,
            wheel,
            tmp_path / "evidence",
            source_mode="export",
            source_revision=REVISION,
        )


def test_nonidentical_comparison_wheel_is_rejected(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    left_dir = tmp_path / "left"
    right_dir = tmp_path / "right"
    left_dir.mkdir()
    right_dir.mkdir()
    left = _wheel(left_dir)
    right = _wheel(right_dir)
    right.write_bytes(right.read_bytes() + b"drift")
    with pytest.raises(ReleaseEvidenceError, match="product boundary|byte-identical"):
        generate_evidence(
            source,
            left,
            tmp_path / "evidence",
            source_mode="export",
            source_revision=REVISION,
            comparison_wheel=right,
        )


def test_same_or_hardlinked_comparison_cannot_prove_two_builds(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    wheel_dir = tmp_path / "wheel"
    wheel_dir.mkdir()
    wheel = _wheel(wheel_dir)
    for comparison in (wheel, tmp_path / "hardlink.whl"):
        if comparison != wheel:
            os.link(wheel, comparison)
        with pytest.raises(ReleaseEvidenceError, match="distinct artifact"):
            generate_evidence(
                source,
                wheel,
                tmp_path / f"evidence-{comparison.name}",
                source_mode="export",
                source_revision=REVISION,
                comparison_wheel=comparison,
            )


def test_output_and_wheel_must_be_outside_source(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    outside = tmp_path / "outside"
    outside.mkdir()
    wheel = _wheel(outside)
    with pytest.raises(ReleaseEvidenceError, match="output must be outside"):
        generate_evidence(
            source,
            wheel,
            source / "evidence",
            source_mode="export",
            source_revision=REVISION,
        )
    inside_dir = source / "dist"
    inside_dir.mkdir()
    inside = inside_dir / wheel.name
    shutil.copyfile(wheel, inside)
    with pytest.raises(ReleaseEvidenceError, match="wheel must be outside"):
        generate_evidence(
            source,
            inside,
            tmp_path / "evidence",
            source_mode="export",
            source_revision=REVISION,
        )


def test_export_source_rejects_symlinks_and_revision_errors(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    (source / "link").symlink_to("source.txt")
    with pytest.raises(ReleaseEvidenceError, match="unsupported entry type"):
        source_identity(source, mode="export", expected_revision=REVISION)
    (source / "link").unlink()
    with pytest.raises(ReleaseEvidenceError, match="lowercase 40-hex"):
        source_identity(source, mode="export", expected_revision="HEAD")
    alias = tmp_path / "source-alias"
    alias.symlink_to(source, target_is_directory=True)
    with pytest.raises(ReleaseEvidenceError, match="non-symlink directory"):
        source_identity(alias, mode="export", expected_revision=REVISION)


def test_git_identity_requires_clean_exact_revision(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    subprocess.run(["git", "init", "-q", str(source)], check=True)
    subprocess.run(
        ["git", "-C", str(source), "config", "user.name", "Test"], check=True
    )
    subprocess.run(
        ["git", "-C", str(source), "config", "user.email", "test@example.invalid"],
        check=True,
    )
    subprocess.run(["git", "-C", str(source), "add", "."], check=True)
    subprocess.run(["git", "-C", str(source), "commit", "-qm", "fixture"], check=True)
    revision = subprocess.check_output(
        ["git", "-C", str(source), "rev-parse", "HEAD"], text=True
    ).strip()
    identity = source_identity(source, mode="git", expected_revision=revision)
    assert identity.revision_verified is True
    (source / "untracked.txt").write_text("dirty")
    with pytest.raises(ReleaseEvidenceError, match="worktree must be clean"):
        source_identity(source, mode="git", expected_revision=revision)


@pytest.mark.parametrize(
    "lock, message",
    (
        (LOCK.replace(b"1" * 64, b"z" * 64), "malformed"),
        (LOCK + LOCK.split(b"paramiko==", 1)[1].join([b"paramiko==", b""]), "unique"),
        (
            LOCK.replace(b"# via -r requirements/requirements-product.in", b"# via missing", 1),
            "roots disagree",
        ),
    ),
)
def test_lock_parser_rejects_malformed_graphs(lock: bytes, message: str) -> None:
    with pytest.raises(ReleaseEvidenceError, match=message):
        parse_product_lock(lock, INPUT)


def test_existing_output_is_never_overwritten(tmp_path: Path) -> None:
    source = _source(tmp_path / "source")
    wheel_dir = tmp_path / "wheel"
    wheel_dir.mkdir()
    wheel = _wheel(wheel_dir)
    output = tmp_path / "evidence"
    output.mkdir()
    marker = output / "owned"
    marker.write_text("preserve")
    with pytest.raises(ReleaseEvidenceError, match="must not already exist"):
        generate_evidence(
            source,
            wheel,
            output,
            source_mode="export",
            source_revision=REVISION,
        )
    assert marker.read_text() == "preserve"


def _documents(output: Path, receipt) -> tuple[dict, dict]:
    return (
        json.loads((output / receipt["spdx"]["name"]).read_bytes()),
        json.loads((output / receipt["provenance"]["name"]).read_bytes()),
    )


def test_evidence_follows_the_licence_the_build_declares(tmp_path: Path) -> None:
    source, wheel, _comparison, output, receipt = _generate_fixture(tmp_path / "private")
    spdx, _provenance = _documents(output, receipt)
    assert spdx["packages"][0]["licenseDeclared"] == "LicenseRef-Proprietary"
    assert spdx["hasExtractedLicensingInfos"][0]["licenseId"] == "LicenseRef-Proprietary"

    public = _source(tmp_path / "public", license_line=b'license = "Apache-2.0"')
    wheel_dir = tmp_path / "public-wheel"
    wheel_dir.mkdir()
    apache = _write_wheel(
        wheel_dir, registry=_registry(),
        metadata=METADATA.replace(b"License: Proprietary", b"License-Expression: Apache-2.0"),
    )
    public_receipt = generate_evidence(
        public, apache, tmp_path / "public-evidence", source_mode="export", source_revision=REVISION
    )
    spdx, _provenance = _documents(tmp_path / "public-evidence", public_receipt)
    assert spdx["packages"][0]["licenseDeclared"] == "Apache-2.0"
    assert "hasExtractedLicensingInfos" not in spdx
    assert b"Proprietary" not in (tmp_path / "public-evidence" / public_receipt["spdx"]["name"]).read_bytes()

    with pytest.raises(ReleaseEvidenceError, match="licence differs"):
        generate_evidence(public, wheel, tmp_path / "mixed", source_mode="export", source_revision=REVISION)
    with pytest.raises(ReleaseEvidenceError, match="licence differs"):
        generate_evidence(source, apache, tmp_path / "mixed", source_mode="export", source_revision=REVISION)
    undeclared = _source(tmp_path / "undeclared", license_line=b"")
    with pytest.raises(ReleaseEvidenceError, match="declares no licence"):
        generate_evidence(undeclared, wheel, tmp_path / "mixed", source_mode="export", source_revision=REVISION)


def test_evidence_identifiers_sit_under_the_site_profile_namespace(tmp_path: Path, monkeypatch) -> None:
    _source_path, _wheel_path, _comparison, output, receipt = _generate_fixture(tmp_path / "neutral")
    spdx, provenance = _documents(output, receipt)
    assert spdx["documentNamespace"].startswith("https://simplwincli.invalid/spdx/")
    profile = tmp_path / "site.json"
    profile.write_text(json.dumps({
        "schema_version": "simplwin.site-profile/v1", "evidence_namespace": "https://builds.example.com/product/",
    }))
    monkeypatch.setenv("SIMPLWIN_SITE_PROFILE", str(profile))
    _source_path, _wheel_path, _comparison, output, receipt = _generate_fixture(tmp_path / "site")
    spdx, provenance = _documents(output, receipt)
    definition = provenance["predicate"]["buildDefinition"]
    assert definition["buildType"] == "https://builds.example.com/product/build-types/reproducible-python-wheel/v1"
    assert provenance["predicate"]["runDetails"]["builder"]["id"] == (
        "https://builds.example.com/product/builders/local-release-evidence/v1"
    )
    assert spdx["documentNamespace"].startswith("https://builds.example.com/product/spdx/")
    profile.write_text("{}")
    with pytest.raises(ReleaseEvidenceError, match="site profile"):
        _generate_fixture(tmp_path / "broken")
