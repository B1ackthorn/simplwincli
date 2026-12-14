import pytest

from simpl_compiler import project_build
from simpl_compiler.build_graph import BUILD_GRAPH_TOOLCHAIN


def frozen_compiler_identity():
    return {
        **BUILD_GRAPH_TOOLCHAIN,
        "implementation_manifest_sha256": "1" * 64,
        "implementation_files": 1,
        "python_implementation": "cpython",
        "python_version": "3.12.3",
        "python_cache_tag": "cpython-312",
        "zlib_version": "1.3",
        "zlib_runtime_version": "1.3",
    }


@pytest.fixture
def frozen_evidence_runtime(monkeypatch):
    monkeypatch.setattr(project_build, "compiler_toolchain_identity", frozen_compiler_identity)


@pytest.fixture(autouse=True)
def _fast_authoring_fixtures(memoized_implementation_manifest, relaxed_store_durability, per_symbol_fixture_builds):
    """Authoring tests build many throwaway stores and compile often."""
