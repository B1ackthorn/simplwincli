"""Index the IR filename properties in a selected official control database export."""

import csv
from collections import defaultdict
from hashlib import sha256
from io import StringIO
from pathlib import Path

from smw_parser.bounded_io import read_bounded
from .library import LibraryError


def control_filenames(entries, properties):
    identities = {}

    def rows(path, key, columns):
        raw = read_bounded(Path(path), maximum=64 * 1024 * 1024)
        identities[key] = sha256(raw).hexdigest()
        reader = csv.DictReader(StringIO(raw.decode("utf-8-sig"), newline=""))
        if not columns <= set(reader.fieldnames or ()):
            raise LibraryError(f"official IR catalog {key} export lacks required columns")
        return reader

    formats = {}
    for row in rows(entries, "entries", {"Control entry ID", "Control Format ID"}):
        cid = row["Control entry ID"]
        if not cid.isdecimal() or cid in formats:
            raise LibraryError("invalid or repeated control entry ID")
        formats[cid] = row["Control Format ID"]
    names = defaultdict(list)
    for row in rows(properties, "properties", {"Control Entry ID", "Property ID", "Value"}):
        cid = row["Control Entry ID"]
        if formats.get(cid) == "1" and row["Property ID"] == "1":
            name = row["Value"]
            if not name or Path(name).name != name or "\\" in name or "/" in name:
                raise LibraryError(f"invalid filename property for control entry {cid}")
            names[name.casefold()].append(cid)
    by_cid = [cid for ids in names.values() for cid in ids]
    if len(set(by_cid)) != len(by_cid):
        raise LibraryError("control entry has competing filename properties")
    return names, identities
