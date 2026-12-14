from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import PurePosixPath
import sqlite3

from simplwin_assets import AssetDescriptor, AssetStore
from .library import LibraryError, _check_index, _index, _library_descriptors, _metadata, _verify_blob


OFFICIAL_MODULES = "crestron-official-modules"
DEFINITIONS = frozenset({"symlib.tio", "symlib2.tio", "iodev.tio"})


@dataclass
class InstalledLibrary:
    store: AssetStore
    descriptor: AssetDescriptor
    connection: sqlite3.Connection

    @property
    def identity(self):
        return {"asset_id": self.descriptor.asset_id, "version": self.descriptor.version,
                "sha256": self.descriptor.sha256}

    def entries(self, name, kind):
        rows = self.connection.execute(
            "SELECT e.document FROM aliases a JOIN entries e ON e.id=a.entry_id WHERE a.alias=? AND e.kind=?",
            (name.casefold(), kind),
        )
        return [json.loads(row[0]) for row in rows]

    def asset(self, entry):
        ref, = entry["assets"]
        asset = self.store.get_asset(ref["asset_id"], ref["version"])
        if asset.sha256 != ref["sha256"] or asset.compatibility.get("origin") != "official":
            raise LibraryError("indexed component disagrees with its official library identity")
        return asset

    def macro_selection(self, name):
        matches = self.entries(name, "module")
        encrypted = any(row.get("definition", {}).get("encrypted") is True
                        and PurePosixPath(self.asset(row).logical_path).name.casefold() == "crsprtct.dat"
                        for row in matches)
        matches = [row for row in matches if self.asset(row).kind == "stock-module"]
        if encrypted and not matches:
            raise LibraryError(f"{name} is stored only in Crestron's encrypted archive crsprtct.dat, which this tool does not decrypt")
        if len(matches) != 1:
            raise LibraryError(f"{name}: {len(matches)} stock module definitions in the paired installation")
        row = matches[0]
        return {"library_id": self.asset(row).compatibility["library"], "version": self.descriptor.version,
                "entry_id": row["summary"]["entry_id"]}

    def driver(self, name):
        matches = [self.asset(row) for row in self.entries(name, "ir")]
        archived = [a for a in matches if a.metadata.get("archive_member", "").casefold() == name.casefold()
                    and "cresirdb.zip" in PurePosixPath(a.logical_path.casefold()).parts]
        choices = archived or [a for a in matches if "archive_member" not in a.metadata]
        if len(choices) > 1:
            raise LibraryError(f"ambiguous installed driver: {name}")
        return choices[0] if choices else None

    def control_ids(self, name, asset):
        if "ir_control_exports" not in _metadata(self.connection)["generation"]:
            return None
        for row in self.entries(name, "ir"):
            if self.asset(row).key == asset.key:
                return row.get("definition", {}).get("control_entry_ids", [])
        return None

    def command_match(self, driver):
        from simplwin_toolchain.ir_inputs import IrInputError, read_driver

        matches = self.entries("ir-content:" + driver.content_digest, "ir")
        if not matches:
            # Older indexes carry the driver header's display name.
            headers = dict(driver.headers)
            label = " ".join(headers.get(tag, b"").decode("latin-1") for tag in (243, 244, 247)).strip()
            rows = self.connection.execute("SELECT document FROM entries WHERE kind='ir' AND sort_name=? LIMIT 65",
                                           (label.casefold(),))
            matches = [json.loads(row[0]) for row in rows]
            if len(matches) > 64:
                return None
        for row in matches:
            asset = self.asset(row)
            try:
                candidate = read_driver(_verify_blob(self.store, asset).read_bytes())
            except IrInputError:
                continue
            if candidate.content_digest == driver.content_digest:
                return asset
        return None

    def bytes(self, asset):
        return _verify_blob(self.store, asset).read_bytes()


def table_definitions(store, tables):
    definitions = {}
    for ref in store.get_snapshot(*tables).assets:
        asset = store.get_asset(ref.asset_id, ref.version)
        name = PurePosixPath(asset.logical_path).name.casefold()
        if name in DEFINITIONS:
            definitions[name] = ref.sha256
    return definitions


def matching_index(store, version, definitions):
    matches = []
    for descriptor in _library_descriptors(store):
        if descriptor.metadata.get("origin") != "official":
            continue
        _check_index(descriptor)
        with _index(store, descriptor) as connection:
            metadata = _metadata(connection)
            generation = metadata["generation"]
            digests = generation.get("definition_sha256", {})
            if metadata["library_id"] == OFFICIAL_MODULES and not metadata["counts"].get("module"):
                continue
            if (metadata["origin"] == "official" and set(digests) == DEFINITIONS and digests == definitions
                    and version == "+".join(str(generation.get(key)) for key in ("crestron_database", "device_database"))):
                matches.append(descriptor)
    if len(matches) > 1:
        raise LibraryError("multiple official component catalogs match the locked programming tables")
    return matches[0] if matches else None


@contextmanager
def installed_library(store_root, tables):
    if not store_root or not tables:
        yield None
        return
    store = AssetStore(store_root, read_only=True)
    descriptor = matching_index(store, tables[1], table_definitions(store, tables))
    if descriptor:
        with _index(store, descriptor) as connection:
            yield InstalledLibrary(store, descriptor, connection)
    else:
        yield None
