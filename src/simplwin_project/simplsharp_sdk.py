from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import tempfile
from typing import Any, Callable, Mapping

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json

from .adopt import SNAPSHOT_CREATED_UTC
from .native_intake import _import_or_reuse

SNAPSHOT_ID = "installed/simplsharp-sdk"
CARRIAGE_KIND = "simplsharp-cpz-carriage"
WITNESS = "SimplSharpHelperInterface.dll"
REQUIRED = ("SimplSharpPro.exe", WITNESS)


class SimplSharpSdkError(ValueError):
    pass


def import_program_sdk(
    store: AssetStore,
    runtime_members: Mapping[str, str],
    release: str,
    supply: Callable[[str], Mapping[str, bytes]],
    gates: Mapping[str, Any],
) -> dict[str, Any]:
    archive = {name.casefold(): digest for name, digest in runtime_members.items()}
    witness = archive.get(WITNESS.casefold())
    if witness is None:
        raise SimplSharpSdkError(f"the imported runtime lacks {WITNESS}")
    files = dict(supply(release))
    digests = {name: sha256(data).hexdigest() for name, data in files.items()}
    missing = [name for name in REQUIRED if name not in files]
    if missing:
        raise SimplSharpSdkError(f"the SDK packages of {release} lack {', '.join(missing)}")
    if digests[WITNESS] != witness:
        raise SimplSharpSdkError(f"the SDK packages of {release} are not the include archive's release: {WITNESS} differs")
    references = []
    with tempfile.TemporaryDirectory(dir=store.tmp_root) as raw, store.transaction() as writer:
        for name in sorted(files):
            path = Path(raw) / name
            path.write_bytes(files[name])
            asset = _import_or_reuse(
                writer, path, asset_id=f"{SNAPSHOT_ID}/{name.casefold()}", version=digests[name],
                content=(digests[name], len(files[name])), kind=CARRIAGE_KIND, logical_path=f"simplsharp-sdk/{name}",
                source_uri="simplwin:setup", license_class="organization-licensed", distribution="server-only",
                metadata={"sdk_release": release},
            )
            references.append(AssetRef(asset.asset_id, asset.version, asset.sha256))
        identity = sha256(canonical_json([r.to_dict() for r in references])).hexdigest()
        snapshot = AssetSnapshot(SNAPSHOT_ID, f"{release}+{identity[:12]}", tuple(references), created_utc=SNAPSHOT_CREATED_UTC)
        writer.create_snapshot(snapshot)
        if writer.validation_report(snapshot.snapshot_id, snapshot.version) is None:
            writer.mark_validated(snapshot.snapshot_id, snapshot.version, gates)
    return {
        "selector": f"{snapshot.snapshot_id}@{snapshot.version}",
        "release": release,
        "files": len(references),
        "archive_members": sum(1 for name, digest in digests.items() if archive.get(name.casefold()) == digest),
    }
