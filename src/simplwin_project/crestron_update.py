from __future__ import annotations

import argparse
import json
import os
import signal
from datetime import datetime, timezone
from pathlib import Path
import shutil
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence

from simplwin_catalog.installed_library import DEFINITIONS, matching_index, table_definitions
from simplwin_assets import (
    AssetNotFoundError, AssetStore, AssetStoreError, SourceError, UpdateConfigError, UpdateCoordinator,
    UpdateSchedule, UpdateScheduler, canonical_json,
)
from simplwin_fsio import FileLock, LockTimeout, cli_help
from smw_parser.bounded_io import read_bounded

from . import crestron_sources as sources

RESULT_SCHEMA = "simplwin.crestron-update-result/v1"
FOLDER_SCHEMA = "simplwin.crestron-installation-folder/v1"
FOLDER_FILE = "installation-folder.json"
STATUS_FILE = "crestron-update.json"
MODES = ("notify-only", "acquire", "promote")
MINIMUM_INTERVAL_SECONDS = 6 * 60 * 60

# Retrying logs in again, so a credential refusal must wait out the minimum interval.
TRANSIENT_REASONS = frozenset({"download-stalled", "download-interrupted", "manifest-unreachable", "sdk-packages-unreachable"})
GATES = {"license": "passed", "provenance": "passed", "integrity": "passed"}
DEFAULT_RETRIES = 3
RUNTIME_INPUT_REASONS = frozenset({"runtime-files-missing", "sdk-release-not-found", "include-archive-key-required"})

REASONS = (
    ("encrypted include member", "include-archive-key-required"),
    ("RUNTIME-IMPORT-FILES-NOT-PUBLIC", "runtime-files-missing"),
    ("RUNTIME-IMPORT-SDK-RELEASE-MISMATCH", "sdk-release-not-found"),
    ("secret is unavailable", "credentials-missing"),
    ("authentication failed", "credentials-rejected"),
    ("host key", "host-key-mismatch"),
    ("innoextract", "extractor-unavailable"),
    ("transfer stalled", "download-stalled"),
    ("SFTP transfer", "download-interrupted"),
    ("upstream", "manifest-unreachable"),
)


class UpdateError(RuntimeError):
    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def default_home() -> Path:
    configured = os.environ.get("SIMPLWIN_CRESTRON_HOME")
    if configured:
        return Path(configured).expanduser()
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "simplwin/crestron"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def classify(error: BaseException) -> str:
    if isinstance(error, UpdateError):
        return error.reason
    text = str(error)
    for needle, reason in REASONS:
        if needle in text:
            return reason
    if isinstance(error, (UpdateConfigError, SourceError)):
        return "acquisition-failed"
    if isinstance(error, AssetStoreError):
        return "store-refused"
    return "update-failed"


def schedule(minimum_interval_seconds: int = MINIMUM_INTERVAL_SECONDS) -> UpdateSchedule:
    return UpdateSchedule("crestron/master-installer", minimum_interval_seconds, 3, 90)


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


def generation_id(crestron_database: str, device_database: str) -> str:
    return f"{crestron_database}+{device_database}"


def read_status(store_root: str | Path) -> dict[str, Any] | None:
    root = Path(store_root).expanduser()
    status: dict[str, Any] = {}
    path = root / STATUS_FILE
    if path.is_file() and not path.is_symlink():
        try:
            status = json.loads(read_bounded(path, maximum=256 * 1024))
        except (OSError, ValueError):
            status = {"status": "unreadable"}
    current = current_generation(root)
    if not status and current is None:
        return None
    return {"current": current, "last_update": status or None}


def current_generation(store_root: str | Path) -> dict[str, Any] | None:
    from .setup import RECEIPT

    path = Path(store_root).expanduser() / RECEIPT
    if not path.is_file() or path.is_symlink():
        return None
    try:
        receipt = json.loads(read_bounded(path, maximum=128 * 1024))
    except (OSError, ValueError):
        return None
    if not isinstance(receipt, dict):
        return None
    generation = receipt.get("generation")
    return {"tables": receipt.get("tables"), "runtime": receipt.get("runtime"),
            **(generation if isinstance(generation, dict) else {})}


def _installers(store: AssetStore, installer_version: str | None = None):
    from simplwin_catalog.device_generation import select_store_installers

    control, device = select_store_installers(store, installer_version)
    windows = sorted((a for a in store.list_assets() if a.asset_id == sources.SIMPL_WINDOWS_ASSET),
                     key=lambda a: _version_key(a.version))
    if not windows:
        raise UpdateError("acquisition-incomplete", f"no {sources.SIMPL_WINDOWS_ASSET} in the store")
    return control, device, windows[-1]


def _registry(crestron_database: str, device_database: str) -> bytes:
    company = "HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Crestron Electronics Inc."
    text = "Windows Registry Editor Version 5.00\r\n\r\n"
    for name, version in (("Crestron Database", crestron_database), ("Device Database", device_database)):
        text += f'[{company}\\{name}]\r\n"Version"="{version}"\r\n\r\n'
    return ("﻿" + text).encode("utf-16-le")


def _move_into(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(source), str(destination))


def _find_directory(root: Path, name: str, *, holds: Callable[[str], bool]) -> Path | None:
    for path in sorted(root.rglob("*")):
        if path.is_dir() and not path.is_symlink() and path.name.casefold() == name.casefold():
            if any(holds(c.name.casefold()) for c in path.iterdir()):
                return path
    return None


def _indexed(store: AssetStore, generation: str) -> bool:
    from simplwin_catalog.device_generation import GENERATION_SNAPSHOT

    try:
        store.get_snapshot(GENERATION_SNAPSHOT, generation)
    except AssetNotFoundError:
        return False
    return True


def index_devices(store: AssetStore, tree: Path, crestron_database: str, device_database: str, *,
                  log: Callable[[str], None] = lambda _: None) -> bool:
    """Index a generation's device names once; whether the store now holds them."""

    from simplwin_catalog.device_generation import is_generation, refresh_generation

    if _indexed(store, crestron_database):
        return True
    if not is_generation(crestron_database):
        return False
    log(f"indexing the devices of {generation_id(crestron_database, device_database)}")
    with tempfile.TemporaryDirectory(dir=store.tmp_root) as scratch, store.transaction() as writer:
        refresh_generation(out_dir=Path(scratch), tree=tree, generation=crestron_database,
                           device_database=device_database, store=writer)
    return True


def record_import(store_root: Path, started_utc: str) -> None:
    """A finished import is the store's latest update and replaces an earlier failure."""

    _write_status(store_root, {
        "schema_version": RESULT_SCHEMA, "started_utc": started_utc, "finished_utc": _now(), "mode": "import",
        "status": "promoted", "failed": None, "serving": current_generation(store_root),
    })


def assemble_folder(
    control: Path, device: Path, simpl_windows: Path, destination: Path, *,
    crestron_database: str, device_database: str, innoextract: str | None,
) -> dict[str, Any]:
    from simplwin_catalog.device_generation import extract_installer, overlay_tree

    destination = Path(destination)
    if destination.exists():
        raise UpdateError("folder-exists", f"installation folder already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f".{destination.name}.partial-", dir=destination.parent))
    try:
        os.chmod(work, 0o755)
        tree = extract_installer(control, work / "database", executable=innoextract)
        staged = extract_installer(device, work / "device", executable=innoextract)
        overlay = overlay_tree(tree, staged)
        shutil.rmtree(staged)
        programming = _find_directory(tree, "Programming", holds=lambda f: f == "symlib.tio")
        if programming is None:
            raise UpdateError("layout-unrecognised", "the Crestron Database installer holds no Programming folder with symlib.tio")
        folder = work / "folder"
        _move_into(programming.parent, folder / "Cresdb")
        ide = extract_installer(simpl_windows, work / "simpl", executable=innoextract)
        application = _find_directory(ide, "app", holds=lambda f: f.startswith("smpwin") and f.endswith(".exe"))
        if application is None:
            raise UpdateError("layout-unrecognised", "the SIMPL Windows installer holds no application folder")
        _move_into(application, folder / "Simpl")
        (folder / "databases.reg").write_bytes(_registry(crestron_database, device_database))
        receipt = {
            "schema_version": FOLDER_SCHEMA,
            "crestron_database": crestron_database,
            "device_database": device_database,
            "overlay": overlay,
            "installers": {"control": control.name, "device": device.name, "simpl_windows": simpl_windows.name},
        }
        (folder / FOLDER_FILE).write_bytes(canonical_json(receipt))
        shutil.rmtree(tree, ignore_errors=True)
        shutil.rmtree(ide, ignore_errors=True)
        os.rename(folder, destination)
        return receipt
    finally:
        shutil.rmtree(work, ignore_errors=True)


def default_snippets(programming: Path) -> list[str]:
    names = {p.name.casefold() for p in programming.iterdir() if p.is_file()}
    for name in ("Symlib2.Tio", "Symlib.Tio"):
        if name.casefold() in names:
            return [name]
    raise UpdateError("layout-unrecognised", f"{programming} holds no symbol library")


def reusable_runtime(store_root: Path, include_archive: Path | None) -> dict[str, Any] | None:
    from hashlib import sha256
    from .setup import selected_installation

    if include_archive is None or not include_archive.is_file():
        return None
    try:
        previous = selected_installation(store_root)
    except ValueError:
        return None
    recorded = previous.get("include_archive_sha256")
    if not recorded or recorded != sha256(include_archive.read_bytes()).hexdigest():
        return None
    snapshot_id, _, version = previous["runtime"].rpartition("@")
    return {"snapshot_id": snapshot_id, "version": version, "selector": previous["runtime"],
            "files": previous["runtime_files"], "shipped_files": previous["shipped_runtime_files"],
            "include_archive_sha256": recorded}


def public_sdk_supply(scratch: Path):
    from .runtime_sources import find_sdk_release

    def supply(index):
        try:
            return find_sdk_release(index, scratch)
        except SourceError as exc:
            raise UpdateError("sdk-packages-unreachable", f"Crestron's public SDK packages could not be fetched: {exc}") from exc

    return supply


def public_program_sdk(scratch: Path):
    from .runtime_sources import sdk_program_files

    return lambda release: sdk_program_files(release, scratch)


def import_folder(store_root: Path, folder: Path, *, generation: dict[str, Any], archive_password_file: Path | None = None,
                  extractions: Sequence[Path] = (), sdk_supply=None, refresh_runtime: bool = False,
                  program_sdk=None) -> dict[str, Any]:
    from hashlib import sha256
    from .setup import SCHEMA, discover, install, selected_installation

    programming = next(p for p in (folder / "Cresdb").iterdir() if p.name.casefold() == "programming")
    snippets = default_snippets(programming)
    inputs = discover(folder, None, list(extractions), snippets, None)
    include = next((p for p in programming.iterdir() if p.name.casefold() == "include4.dat"), None)
    reuse = None if refresh_runtime else reusable_runtime(store_root, include)
    try:
        try:
            previous_sdk = selected_installation(store_root).get("simplsharp_sdk")
        except ValueError:
            previous_sdk = None
        result = install(store_root, inputs, GATES, snippets, snippets, archive_password_file, reuse, sdk_supply,
                         program_sdk, previous_sdk)
    except ValueError as exc:
        try:
            recorded = selected_installation(store_root).get("include_archive_sha256")
        except ValueError:
            recorded = None
        if (reuse is None and recorded and include is not None and recorded != sha256(include.read_bytes()).hexdigest()
                and classify(exc) in RUNTIME_INPUT_REASONS):
            raise UpdateError(classify(exc), f"include4.dat changed since the last import; {exc}") from exc
        raise
    return {**result, "schema_version": SCHEMA, "generation": generation}


def write_receipt(store_root: Path, receipt: Mapping[str, Any]) -> None:
    from .setup import RECEIPT

    final = store_root / RECEIPT
    if final.exists():
        shutil.copy2(final, store_root / (RECEIPT + ".previous"))
    with tempfile.TemporaryDirectory(dir=store_root) as stage:
        pending = Path(stage) / RECEIPT
        pending.write_bytes(canonical_json(dict(receipt)))
        pending.replace(final)


def _swap_link(link: Path, target: Path) -> None:
    pending = link.with_name(link.name + ".new")
    pending.unlink(missing_ok=True)
    if os.name == "nt":
        # Windows needs a two-step directory-link swap and may require a junction.
        try:
            pending.symlink_to(target, target_is_directory=True)
        except OSError:
            import _winapi

            _winapi.CreateJunction(str(target), str(pending))
        link.unlink(missing_ok=True)
        os.rename(pending, link)
        return
    pending.symlink_to(target)
    os.replace(pending, link)


def _write_status(store_root: Path, result: Mapping[str, Any]) -> None:
    store_root.mkdir(parents=True, exist_ok=True)
    pending = store_root / (STATUS_FILE + ".new")
    pending.write_bytes(canonical_json(dict(result)))
    os.replace(pending, store_root / STATUS_FILE)


def _refuse_link(path: Path) -> None:
    if path.is_symlink() or path.is_junction():
        raise UpdateError("linked-path", f"update path must not be a link: {path.name}")


def run_update(
    store_root: str | Path, home: str | Path, *, resolver, mode: str = "promote", force: bool = False,
    coordinator: UpdateCoordinator | None = None, innoextract: str | None = None, retries: int = DEFAULT_RETRIES,
    retry_delay_seconds: float = 5.0, sleep: Callable[[float], None] = time.sleep,
    source_config: Mapping[str, Any] | None = None, archive_password_file: Path | None = None,
    extractions: Sequence[Path] = (), log: Callable[[str], None] = lambda _: None,
    minimum_interval_seconds: int = MINIMUM_INTERVAL_SECONDS, sdk_supply=None,
    refresh_runtime: bool = False, program_sdk=None,
) -> dict[str, Any]:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    store_root = Path(store_root).expanduser().resolve()
    home = Path(home).expanduser().resolve()
    config = dict(source_config or sources.source_config())
    result: dict[str, Any] = {
        "schema_version": RESULT_SCHEMA, "started_utc": _now(), "mode": mode, "status": "running",
        "found": [], "acquired": [], "events": [], "changed": [], "promoted": None, "failed": None,
        "previous": current_generation(store_root),
    }
    home.mkdir(parents=True, exist_ok=True)
    store_root.mkdir(parents=True, exist_ok=True)
    lock = FileLock(home / ".update.lock", timeout=0, follow_symlinks=True)
    try:
        lock.acquire()
    except LockTimeout:
        return {**result, "status": "busy", "detail": "another update holds the lock"}
    try:
        staging = home / ".staging"
        generations = home / "generations"
        if mode != "notify-only":
            _refuse_link(staging)
            _refuse_link(generations)
        store = AssetStore(store_root, create=True, read_only=False)
        last = read_status(store_root)
        coordinator = coordinator or UpdateCoordinator()
        evaluation = UpdateScheduler(coordinator=coordinator).run(
            schedule(minimum_interval_seconds), config, store, force=force or _recovering(last))
        if evaluation.get("due") is False:
            result.update(status="not-due", next_due_utc=evaluation["next_due_utc"])
            return result
        if evaluation.get("status") == "failed":
            raise UpdateError(classify(RuntimeError(evaluation["error"]["message"])), evaluation["error"]["message"])
        plan = coordinator.discover(config)
        result["found"] = [{"asset_id": c.asset_id, "version": c.version} for c in plan.candidates]
        known = []
        for candidate in plan.candidates:
            try:
                store.get_asset(candidate.asset_id, candidate.version)
                known.append(candidate.asset_id)
            except AssetNotFoundError:
                pass
        if mode == "notify-only":
            result["status"] = "notify-only"
            result["update_available"] = len(known) != len(plan.candidates) or _newer(result["previous"], plan)
            return result
        shutil.rmtree(staging, ignore_errors=True)
        events: list[dict[str, Any]] = []
        try:
            coordinator.apply(plan, store, staging, secrets=resolver, retries=retries,
                              retry_delay_seconds=retry_delay_seconds, sleep=sleep, events=events)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        result["events"] = events
        result["acquired"] = [{"asset_id": e["asset_id"], "version": e["version"]} for e in events if e["event"] == "downloaded"]
        control, device, windows = _installers(store)
        generation = generation_id(control.version, device.version)
        previous = result["previous"] or {}
        folder = generations / generation
        _refuse_link(folder)
        indexed = _indexed(store, control.version)
        if (indexed and previous.get("id") == generation and folder.is_dir()
                and not refresh_runtime and not _lacks_program_sdk(store_root, force)):
            from .native_intake import parse_selector

            tables = parse_selector(previous["tables"], "tables")
            if matching_index(store, tables[1], table_definitions(store, tables)):
                from simplwin_catalog.device_cues import import_device_cues

                import_device_cues(store, store.get_snapshot(*tables))
                result["status"] = "current"
                return result
        result["changed"] = [{"from": previous.get("id"), "to": generation}]
        if not folder.is_dir():
            log(f"extracting {generation}")
            assemble_folder(Path(store.blob_path(control.sha256)), Path(store.blob_path(device.sha256)),
                            Path(store.blob_path(windows.sha256)), folder, crestron_database=control.version,
                            device_database=device.version, innoextract=innoextract)
        if not indexed:
            index_devices(store, folder / "Cresdb", control.version, device.version, log=log)
        result["modules"] = import_modules(store, folder, control.version, device.version, log=log)
        if mode == "acquire":
            result["status"] = "acquired"
            result["candidate"] = generation
            return result
        log(f"importing {generation}")
        with tempfile.TemporaryDirectory(prefix=".sdk-", dir=home) as sdk_scratch:
            receipt = import_folder(store_root, folder, generation={
                "id": generation, "crestron_database": control.version, "device_database": device.version,
                "folder": str(folder), "promoted_utc": _now()},
                archive_password_file=archive_password_file, extractions=extractions,
                sdk_supply=sdk_supply or public_sdk_supply(Path(sdk_scratch)), refresh_runtime=refresh_runtime,
                program_sdk=program_sdk or public_program_sdk(Path(sdk_scratch)))
        from .native_intake import parse_selector

        tables = parse_selector(receipt["tables"], "tables")
        if not matching_index(store, tables[1], table_definitions(store, tables)):
            raise UpdateError("module-index-mismatch", "official module index differs from the imported programming tables")
        _promote(store, store_root, home, folder, receipt, control.version)
        result["promoted"] = receipt["generation"]
        result["status"] = "current" if previous.get("id") == generation and previous.get("runtime") == receipt["runtime"] else "promoted"
        return result
    except BaseException as exc:  # noqa: BLE001 - every failure is reported, and nothing was promoted
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            result["failed"] = {"reason": "interrupted", "detail": type(exc).__name__}
            result["status"] = "failed"
            raise
        result["failed"] = {"reason": classify(exc), "detail": _scrub(str(exc))}
        result["status"] = "failed"
        return result
    finally:
        result["finished_utc"] = _now()
        result["serving"] = current_generation(store_root)
        # A skipped tick must preserve the previous run's outcome.
        if result["status"] not in ("busy", "not-due"):
            _write_status(store_root, result)
        lock.release()


def _lacks_program_sdk(store_root: Path, retry: bool) -> bool:
    from .setup import selected_installation

    try:
        receipt = selected_installation(store_root)
    except ValueError:
        return False
    return "simplsharp_sdk" not in receipt or (retry and receipt["simplsharp_sdk"] is None)


def _recovering(last: Mapping[str, Any] | None) -> bool:
    update = (last or {}).get("last_update") or {}
    failed = update.get("failed") if update.get("status") == "failed" else None
    return isinstance(failed, Mapping) and failed.get("reason") in TRANSIENT_REASONS


def _newer(previous: Mapping[str, Any] | None, plan) -> bool:
    versions = {c.asset_id: c.version for c in plan.candidates}
    offered = versions.get("crestron/control-database-installer")
    return bool(offered and (not previous or previous.get("crestron_database") != offered))


def _promote(store: AssetStore, store_root: Path, home: Path, folder: Path, receipt: Mapping[str, Any], generation: str) -> None:
    """The receipt commits promotion. Restore both pointers if the receipt write fails."""

    from simplwin_catalog.device_generation import GENERATION_SNAPSHOT

    link = home / "current"
    try:
        before = store.resolve_channel(GENERATION_SNAPSHOT).version
    except AssetNotFoundError:
        before = None
    try:
        linked = Path(os.readlink(link))
    except OSError:
        linked = None
    store.mark_validated(GENERATION_SNAPSHOT, generation, GATES)
    store.promote(GENERATION_SNAPSHOT, generation)
    try:
        _swap_link(link, folder)
        write_receipt(store_root, receipt)
    except BaseException:
        if linked is not None:
            _swap_link(link, linked)
        else:
            link.unlink(missing_ok=True)
        if before is not None:
            store.promote(GENERATION_SNAPSHOT, before)
        else:
            store.withdraw_channel(GENERATION_SNAPSHOT)
        raise


def import_modules(store: AssetStore, folder: Path, version: str, device_database: str, *, log=lambda _: None):
    from hashlib import sha256
    from simplwin_catalog.library_ingest import MAX_FILE_BYTES, ensure_official_library
    from .setup import _locate

    tree = _locate(folder, "Cresdb")
    definitions = {}
    for name in sorted(DEFINITIONS):
        path = _locate(tree, "Programming/" + name) if tree else None
        if path is None:
            raise UpdateError("module-index-mismatch", f"missing official module definition file: {name}")
        definitions[name] = sha256(read_bounded(path, maximum=MAX_FILE_BYTES)).hexdigest()
    return ensure_official_library(store, tree, version, device_database, definitions, log)


def _scrub(text: str) -> str:
    return text.replace("\r", " ").replace("\n", " ")[:500]


def serve(
    store_root: str | Path, home: str | Path, *, every: float, hold: Callable[[], str | None] = lambda: None,
    runs: int | None = None, sleep: Callable[[float], None] = time.sleep,
    log: Callable[[str], None] = lambda _: None, **options: Any,
) -> int:
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    done = 0
    while not stopping and (runs is None or done < runs):
        reason = hold()
        if reason:
            log(f"update held: {reason}")
        else:
            try:
                result = run_update(store_root, home, log=log, **options)
                failed = result.get("failed") or {}
                log(f"update {result['status']}" + (f": {failed['reason']}" if failed else ""))
            except Exception as exc:  # noqa: BLE001 - a bad cycle must not end the schedule
                log(f"update crashed: {classify(exc)}")
        done += 1
        waited = 0.0
        while not stopping and waited < every and (runs is None or done < runs):
            sleep(min(1.0, every - waited))
            waited += 1.0
    return 0


def _paths(value: str | None) -> list[Path]:
    return [Path(part) for part in (value or "").split(os.pathsep) if part]


def main(argv=None) -> int:
    from .setup import default_store

    parser = argparse.ArgumentParser(
        prog="simplwin update", description="Acquire, index and promote the Crestron databases from the Master Installer.")
    parser.add_argument("--store", type=Path, default=default_store(), help=cli_help.STORE + "; default %(default)s")
    parser.add_argument("--crestron-home", type=Path, default=None, help="where the downloaded plain installation folder is kept")
    parser.add_argument("--mode", choices=MODES, default=os.environ.get("SIMPLWIN_UPDATE_MODE", "promote"),
                        help="notify-only reports; acquire also downloads and indexes; promote also serves it")
    parser.add_argument("--force", action="store_true", help="ignore the minimum interval")
    parser.add_argument("--every", type=float, metavar="SECONDS",
                        help="stay resident and run every SECONDS instead of once; a timer is the usual trigger")
    parser.add_argument("--min-interval", type=int, metavar="SECONDS",
                        default=int(os.environ.get("SIMPLWIN_UPDATE_MIN_INTERVAL", MINIMUM_INTERVAL_SECONDS)),
                        help="least time between upstream checks (60 to 2678400; default 6 hours)")
    parser.add_argument("--secret-root", type=Path, help="directory of file secrets (default $SIMPLWIN_SECRET_ROOT, /run/secrets)")
    parser.add_argument("--innoextract", help="innoextract executable (default: $SIMPLWIN_INNOEXTRACT, then innoextract on PATH)")
    parser.add_argument("--archive-password-file", type=Path,
                        default=Path(os.environ["SIMPLWIN_ARCHIVE_PASSWORD_FILE"]) if os.environ.get("SIMPLWIN_ARCHIVE_PASSWORD_FILE") else None,
                        help=argparse.SUPPRESS)
    parser.add_argument("--extraction", type=Path, action="append", default=[],
                        help="an installed extraction folder supplying include4.dat members that match the archive (repeatable)")
    parser.add_argument("--program", type=Path, action="append", default=[], metavar="LPZ",
                        help="an .lpz this SIMPL Windows release compiled, for runtime files Crestron does not publish "
                             "(repeatable; or $SIMPLWIN_UPDATE_PROGRAMS)")
    parser.add_argument("--status", action="store_true", help="print the current generation and the last result, then exit")
    args = parser.parse_args(argv)
    if args.status:
        print(json.dumps(read_status(args.store.expanduser().resolve()), indent=2))
        return 0
    options = dict(resolver=sources.secret_resolver(args.secret_root), mode=args.mode, innoextract=args.innoextract,
                   archive_password_file=args.archive_password_file,
                   extractions=[*args.extraction, *args.program, *_paths(os.environ.get("SIMPLWIN_UPDATE_EXTRACTIONS")),
                                *_paths(os.environ.get("SIMPLWIN_UPDATE_PROGRAMS"))],
                   minimum_interval_seconds=args.min_interval)
    home = args.crestron_home or default_home()
    log = lambda line: print(line, file=sys.stderr, flush=True)  # noqa: E731
    if args.every is not None:
        return serve(args.store, home, every=args.every, log=log, **options)
    result = run_update(args.store, home, force=args.force, log=log, **options)
    print(json.dumps(result, indent=2))
    return 3 if result["status"] == "failed" else 0
