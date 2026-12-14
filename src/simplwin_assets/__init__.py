"""Content-addressed dependency service for SimplWinCLI."""

from .models import (
    ASSET_SCHEMA,
    SNAPSHOT_SCHEMA,
    AssetContractError,
    AssetDescriptor,
    AssetRef,
    AssetSnapshot,
    canonical_json,
)
from .store import (
    AssetConflictError,
    AssetNotFoundError,
    AssetStore,
    AssetStoreError,
)
__all__ = [
    "ASSET_SCHEMA",
    "SNAPSHOT_SCHEMA",
    "AssetConflictError",
    "AssetContractError",
    "AssetDescriptor",
    "AssetNotFoundError",
    "AssetRef",
    "AssetSnapshot",
    "AssetStore",
    "AssetStoreError",
    "MirrorClient",
    "MirrorError",
    "MirrorSyncResult",
    "CrestronMasterManifestSource",
    "CrestronProduct",
    "EnvironmentDevSecretResolver",
    "FileSecretResolver",
    "HttpPolicy",
    "HttpSource",
    "InnoPayloadExtractor",
    "LayeredSecretResolver",
    "NuGetV3Source",
    "SftpCredentialRefs",
    "SftpSource",
    "SourceError",
    "TransientSourceError",
    "AcquisitionCandidate",
    "UpdateConfigError",
    "UpdateCoordinator",
    "UpdatePlan",
    "UpdateSchedule",
    "UpdateScheduler",
    "load_source_config",
    "load_update_plan",
    "load_update_schedule",
    "retention_report",
    "TreeImportError",
    "import_module_tree",
    "canonical_json",
    "make_http_handler",
]


_LAZY = {
    ".mirror": ("MirrorClient", "MirrorError", "MirrorSyncResult", "make_http_handler"),
    ".sources": (
        "CrestronMasterManifestSource", "CrestronProduct", "EnvironmentDevSecretResolver", "FileSecretResolver",
        "HttpPolicy", "HttpSource", "InnoPayloadExtractor", "LayeredSecretResolver", "NuGetV3Source",
        "SftpCredentialRefs", "SftpSource", "SourceError", "TransientSourceError",
    ),
    ".updates": (
        "AcquisitionCandidate", "UpdateConfigError", "UpdateCoordinator", "UpdatePlan", "load_source_config",
        "load_update_plan",
    ),
    ".scheduler": ("UpdateSchedule", "UpdateScheduler", "load_update_schedule", "retention_report"),
    ".importers": ("TreeImportError", "import_module_tree"),
}


def __getattr__(name: str):
    """Import network, update and catalog modules on first use: a build needs only the model and store."""

    for module, names in _LAZY.items():
        if name in names:
            from importlib import import_module

            loaded = import_module(module, __name__)
            globals().update({item: getattr(loaded, item) for item in names})
            return globals()[name]
    raise AttributeError(name)
