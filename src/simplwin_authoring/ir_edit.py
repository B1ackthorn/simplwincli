"""Derive a fresh IR closure for edits using only files in the project's locked snapshots."""

from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from simplwin_toolchain.ir_discovery import discover_ir_inputs, select_ir_files
from simplwin_toolchain.ir_edit import edit_symbol, symbol_driver
from simplwin_toolchain.ir_inputs import IrAssetLock, IrInputError, MAX_DRIVER_BYTES, _flat_name, read_driver
from smw_parser.bounded_io import read_bounded


class LockedIrFiles:
    def __init__(self, context, source):
        self.files = {}
        locks = []
        for role in ("user", "official"):
            snapshot = context.snapshots.get(role)
            for ref in snapshot.assets if snapshot else ():
                key = (ref.asset_id, ref.version)
                asset = context.descriptors[key]
                if asset.kind not in {"ir-driver", "ir-input-lock"}:
                    continue
                data = read_bounded(context.blobs[key], maximum=MAX_DRIVER_BYTES)
                if len(data) != asset.size or sha256(data).hexdigest() != asset.sha256:
                    raise IrInputError(f"locked IR asset changed: {asset.logical_path}")
                if asset.kind == "ir-input-lock":
                    locks.append(IrAssetLock.from_dict(json.loads(data)))
                    continue
                name = _flat_name(Path(asset.logical_path).name)
                origin = asset.metadata.get("ir_origin") or ("stock" if role == "official" else "user")
                if origin not in {"stock", "user", "project"}:
                    raise IrInputError(f"unclassified locked IR origin: {name}")
                previous = self.files.setdefault((origin, name.casefold()), (name, data))
                if previous[1] != data:
                    raise IrInputError(f"ambiguous locked {origin} driver: {name}")
        if len(locks) != 1 or locks[0].source_sha256 != sha256(source).hexdigest():
            raise IrInputError("IR edits require the source-bound driver lock from project adoption")
        self.original = locks[0]
        for asset in self.original.assets:
            item = self.files.get((asset.origin, asset.filename.casefold()))
            if item is None or sha256(item[1]).hexdigest() != asset.sha256:
                raise IrInputError(f"locked driver differs from the adopted input: {asset.filename}")

    @contextmanager
    def roots(self):
        with tempfile.TemporaryDirectory(prefix="simplwin-ir-edit-") as work:
            paths = {origin: Path(work) / origin for origin in ("project", "user", "stock")}
            for directory in paths.values():
                directory.mkdir()
            for (origin, _), (name, data) in self.files.items():
                (paths[origin] / name).write_bytes(data)
            yield {origin + "_search_roots": [path] for origin, path in paths.items()}

    def apply(self, document, operation):
        symbol, db = symbol_driver(document, operation.symbol_handle)
        name = db.get("DrF")
        replacement = operation.rebind
        driver = origin = cid = None
        if replacement:
            name, origin = replacement["filename"], replacement["origin"]
            item = self.files.get((origin, name.casefold()))
            if item is None or sha256(item[1]).hexdigest() != replacement["sha256"]:
                raise IrInputError(f"rebind requires the exact locked {origin} driver: {name}")
            driver = read_driver(item[1])
            if origin == "stock":
                rows = [a for a in self.original.assets if a.sha256 == replacement["sha256"] and a.provenance
                        and a.provenance["verification"]["tier"] == "V1" and a.filename.casefold() == name.casefold()]
                if len(rows) != 1 or len(rows[0].provenance["catalog"]["cids"]) != 1:
                    raise IrInputError(f"{name} requires a unique locked catalog CID")
                cid, = rows[0].provenance["catalog"]["cids"]
        elif operation.shape == "driver":
            with self.roots() as roots:
                _, found, _ = select_ir_files(document.to_bytes(), **roots)
            driver = read_driver(next(data for key, data in found.items() if key.casefold() == name.casefold()))
        before = dict(symbol.pairs)
        edit_symbol(document, operation.symbol_handle, operation.shape, driver, replacement=name if replacement else None,
                    origin=origin, stock_cid=cid)
        touched = {int(v) for k, v in before.items() if k.startswith("I") and k[1:].isdigit() and v.isdecimal()}
        return {"symbol_handle": operation.symbol_handle, "db_handle": db.get("H"), "signals": sorted(touched),
                "filename": name, "shape": operation.shape}

    def verify_candidate(self, source):
        with self.roots() as roots:
            result = discover_ir_inputs(source, **roots)
        return {"lock": result.lock.to_dict(), "lock_sha256": result.lock.digest, "wired_inputs": len(result.expectation.commands)}
