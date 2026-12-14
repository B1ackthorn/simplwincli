"""Package the Studio panel from its local files and installed CH5 assets."""

from datetime import UTC, datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parent
PACKAGES = ROOT / "node_modules" / "@crestron"
UMD = PACKAGES / "ch5-crcomlib" / "build_bundles" / "umd"
FILES = {
    "index.html": ROOT / "src/index.html",
    "room.css": ROOT / "src/room.css",
    "room.js": ROOT / "src/room.js",
    "lib/cr-com-lib.js": UMD / "cr-com-lib.js",
    "lib/cr-com-lib.js.LICENSE.txt": UMD / "cr-com-lib.js.LICENSE.txt",
    "lib/ch5-theme.css": PACKAGES / "ch5-theme/output/themes/css/ch5-theme.css",
    "lib/ch5-crcomlib-LICENSE.txt": PACKAGES / "ch5-crcomlib/LICENSE.txt",
    "lib/ch5-theme-LICENSE.txt": PACKAGES / "ch5-theme/LICENSE.txt",
}


def build() -> Path:
    content = BytesIO()
    with ZipFile(content, "w", compression=ZIP_DEFLATED) as project:
        for name, path in FILES.items():
            if path.resolve() != path or not path.is_file():
                raise ValueError(f"Expected a regular file at {path.relative_to(ROOT)}")
            project.writestr(name, path.read_bytes())
        project.writestr("appui/manifest", "apptype:ch5")

    payload = content.getvalue()
    manifest = {
        "projectname": "studio.ch5",
        "modifiedtime": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "sha-256": sha256(payload).hexdigest(),
    }
    output = ROOT / "dist" / "studio.ch5z"
    if output.parent.resolve() != output.parent:
        raise ValueError("Expected a local dist directory")
    output.parent.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp:
        archive = Path(temp) / output.name
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("studio.ch5", payload)
            bundle.writestr("studio_manifest.json", json.dumps(manifest, separators=(",", ":")))
        archive.replace(output)
    return output


if __name__ == "__main__":
    try:
        print(build().relative_to(ROOT))
    except (OSError, ValueError) as error:
        raise SystemExit(f"Cannot build Studio. {error}") from error
