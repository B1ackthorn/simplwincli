"""The Crestron Master Installer sources a setup or scheduled update acquires from."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from simplwin_assets import LayeredSecretResolver

MANIFEST_URL = "https://www.crestron.com/liveupdate/MasterInstallerSFTP.xml"
SECRET_ROOT_ENV = "SIMPLWIN_SECRET_ROOT"
DEFAULT_SECRET_ROOT = "/run/secrets"
USERNAME_REF = "vault:crestron/master-installer-username"
PASSWORD_REF = "vault:crestron/master-installer-password"

DATABASES_SNAPSHOT = "crestron/programming-databases"
SIMPL_WINDOWS_SNAPSHOT = "crestron/simpl-windows"
SIMPL_WINDOWS_ASSET = "crestron/simpl-windows-installer"

_ACQUISITION = {
    "mode": "sftp",
    "host": "ftp.crestron.com",
    "port": 22,
    "host_key_sha256": "SHA256:Lg/gs6+DnG3V+xaEuMESKV2W5uP8d3/9hILkSIqaOxw",
    "username_ref": USERNAME_REF,
    "password_ref": PASSWORD_REF,
}


def _product(asset_id: str, kind: str, directory: str) -> dict[str, Any]:
    return {
        "asset_id": asset_id,
        "kind": kind,
        "logical_path": f"upstream/{directory}/{{version}}/{{filename}}",
        "license_class": "organization-licensed",
        "distribution": "full-mirror",
        "media_type": "application/vnd.microsoft.portable-executable",
        "compatibility": {},
        "metadata": {"payload_format": "inno-setup", "execution_policy": "never-execute"},
    }


def source_config() -> dict[str, Any]:
    """Products 9 and 10 (the databases) and 2 (SIMPL Windows), in the asset-sources/v1 form."""

    return {
        "schema_version": "simplwin.asset-sources/v1",
        "sources": [
            {
                "source_id": "crestron/master-manifest",
                "type": "crestron-master-manifest",
                "manifest_url": MANIFEST_URL,
                "snapshot_id": "crestron/programming-databases",
                "acquisition": dict(_ACQUISITION),
                "products": {
                    "9": _product("crestron/control-database-installer", "crestron-database", "control-database"),
                    "10": _product("crestron/device-database-installer", "device-database", "device-database"),
                },
            },
            {
                "source_id": "crestron/master-simpl-windows",
                "type": "crestron-master-manifest",
                "manifest_url": MANIFEST_URL,
                "snapshot_id": SIMPL_WINDOWS_SNAPSHOT,
                "acquisition": dict(_ACQUISITION),
                "products": {"2": _product(SIMPL_WINDOWS_ASSET, "simpl-windows", "simpl-windows")},
            },
        ],
    }


def secret_resolver(secret_root: str | Path | None = None, environ: Mapping[str, str] | None = None):
    """File secrets first, then `SIMPLWIN_CRESTRON_MASTER_INSTALLER_USERNAME` / `_PASSWORD`."""

    environment = os.environ if environ is None else environ
    root = secret_root or environment.get(SECRET_ROOT_ENV) or DEFAULT_SECRET_ROOT
    return LayeredSecretResolver(root, environment)
