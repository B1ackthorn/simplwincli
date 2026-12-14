"""The image's scheduled Crestron database update, run as its own process apart from the server."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
from typing import Mapping

from simplwin_assets import SourceError
from simplwin_project import crestron_sources, crestron_update

OFF_VALUES = frozenset({"off", "0", "false", "no"})
DEFAULT_INTERVAL_SECONDS = 3600


def switched_off(environ: Mapping[str, str]) -> bool:
    return environ.get("SIMPLWIN_CRESTRON_UPDATE", "").strip().casefold() in OFF_VALUES


def credentials_configured(environ: Mapping[str, str]) -> bool:
    resolver = crestron_sources.secret_resolver(None, environ)
    try:
        for reference in (crestron_sources.USERNAME_REF, crestron_sources.PASSWORD_REF):
            resolver.resolve(reference)
    except SourceError:
        return False
    return True


def hold_reason(environ: Mapping[str, str], store: Path) -> str | None:
    if switched_off(environ):
        return "switched off by SIMPLWIN_CRESTRON_UPDATE"
    if not credentials_configured(environ):
        return "Master Installer credentials are not configured"
    if not os.access(store, os.W_OK):
        return f"the asset store is not writable: {store}"
    return None


def _prepare_tmpdir(environ: Mapping[str, str], home: Path) -> str | None:
    configured = environ.get("TMPDIR")
    if not configured:
        return None
    path = Path(configured).absolute()
    home = home.expanduser().absolute()
    try:
        directory = path.resolve()
        if not directory.is_relative_to(home.resolve()):
            if path.is_relative_to(home):
                return f"TMPDIR must resolve within the Crestron home: {path}"
            return None
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=directory):
            pass
    except (OSError, RuntimeError) as exc:
        return f"cannot use TMPDIR {path}: {exc}"
    # tempfile may have cached a fallback before the directory existed.
    tempfile.tempdir = str(directory)
    return None


def main(environ: Mapping[str, str] = os.environ, *, runs: int | None = None, sleep=None) -> int:
    store = Path(environ.get("SIMPLWIN_ASSET_STORE", "/assets")).expanduser()
    home = Path(environ["SIMPLWIN_CRESTRON_HOME"]) if environ.get("SIMPLWIN_CRESTRON_HOME") else crestron_update.default_home()
    extractions = [Path(p) for name in ("SIMPLWIN_UPDATE_EXTRACTIONS", "SIMPLWIN_UPDATE_PROGRAMS")
                   for p in environ.get(name, "").split(os.pathsep) if p]
    password_file = environ.get("SIMPLWIN_ARCHIVE_PASSWORD_FILE")
    options = {"sleep": sleep} if sleep else {}
    return crestron_update.serve(
        store, home,
        every=float(environ.get("SIMPLWIN_CRESTRON_UPDATE_INTERVAL", DEFAULT_INTERVAL_SECONDS)),
        hold=lambda: hold_reason(environ, store) or _prepare_tmpdir(environ, home), runs=runs,
        log=lambda line: print(f"simplwin-update: {line}", file=sys.stderr, flush=True),
        resolver=crestron_sources.secret_resolver(None, environ),
        mode=environ.get("SIMPLWIN_UPDATE_MODE", "promote"), innoextract=environ.get("SIMPLWIN_INNOEXTRACT"),
        archive_password_file=Path(password_file) if password_file else None, extractions=extractions,
        minimum_interval_seconds=int(environ.get("SIMPLWIN_UPDATE_MIN_INTERVAL", crestron_update.MINIMUM_INTERVAL_SECONDS)),
        **options,
    )


if __name__ == "__main__":
    raise SystemExit(main())
